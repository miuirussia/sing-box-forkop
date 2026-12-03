package interrupt

import (
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type closeBarrierConn struct {
	net.Conn
	barrier *sync.WaitGroup
}

type retirementGateConn struct {
	net.Conn
	release <-chan struct{}
}

func (c *retirementGateConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

func TestRetirementPrecedesCloseAndFollowsNestedGroups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner, outer := NewGroup(), NewGroup()
		client, peer := net.Pipe()
		defer peer.Close()
		release := make(chan struct{})
		old := inner.NewConn(&retirementGateConn{Conn: client, release: release}, false)
		nested := outer.NewConn(old, false)
		retained, retainedPeer := net.Pipe()
		defer retainedPeer.Close()
		external := inner.NewConn(retained, true)
		if IsRetired(nested) || IsRetired(external) {
			t.Fatal("an active transport was marked retired")
		}
		inner.InterruptAsync(false)
		synctest.Wait()
		if !IsRetired(nested) || IsRetired(external) {
			t.Error("retirement missed the nested path or included a retained external connection")
		}
		freshClient, freshPeer := net.Pipe()
		defer freshPeer.Close()
		fresh := inner.NewConn(freshClient, false)
		close(release)
		synctest.Wait()
		if IsRetired(fresh) || IsRetired(external) {
			t.Error("old cleanup retired a new or retained transport")
		}
		fresh.Close()
		external.Close()
		if !IsRetired(fresh) || !IsRetired(external) {
			t.Error("a closed transport could still be reused")
		}
	})
}

func (c *closeBarrierConn) Close() error {
	c.barrier.Done()
	c.barrier.Wait()
	return c.Conn.Close()
}

func TestNestedGroupsInterruptWithoutDeadlock(t *testing.T) {
	groupA := NewGroup()
	groupB := NewGroup()
	barrier := &sync.WaitGroup{}
	barrier.Add(2)

	barrierA, barrierAPeer := net.Pipe()
	barrierB, barrierBPeer := net.Pipe()
	t.Cleanup(func() {
		barrierAPeer.Close()
		barrierBPeer.Close()
	})
	groupA.NewConn(&closeBarrierConn{Conn: barrierA, barrier: barrier}, true)
	groupB.NewConn(&closeBarrierConn{Conn: barrierB, barrier: barrier}, true)

	connA, connAPeer := net.Pipe()
	connB, connBPeer := net.Pipe()
	t.Cleanup(func() {
		connAPeer.Close()
		connBPeer.Close()
	})
	wrapperA := groupA.NewConn(connA, true)
	wrapperB := groupB.NewConn(connB, true)
	groupA.NewConn(wrapperB, true)
	groupB.NewConn(wrapperA, true)

	done := make(chan struct{}, 2)
	go func() {
		groupA.Interrupt(true)
		done <- struct{}{}
	}()
	go func() {
		groupB.Interrupt(true)
		done <- struct{}{}
	}()

	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	for range 2 {
		select {
		case <-done:
		case <-timeout.C:
			t.Fatal("nested group interrupt deadlocked")
		}
	}
}
