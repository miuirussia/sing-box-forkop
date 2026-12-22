package rule

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	convertor "github.com/sagernet/sing-box/common/convertor/ruleset"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service/filemanager"

	"go4.org/netipx"
)

var _ adapter.RuleSet = (*LocalRuleSet)(nil)

type LocalRuleSet struct {
	ctx          context.Context
	logger       logger.Logger
	tag          string
	providerType string
	access       sync.RWMutex

	content      atomic.Pointer[ruleSetContent]
	ipCIDRExport *ruleSetIPCIDRExport
	updatedAt    time.Time
	revision     uint64
	// fileFormat is the configured format, which stays auto across reloads, while
	// contentFormat is the format the loaded content turned out to be in.
	fileFormat    string
	contentFormat string
	path          string
	callbacks     list.List[adapter.RuleSetUpdateCallback]
	refs          atomic.Int32
}

func NewLocalRuleSet(ctx context.Context, logger logger.Logger, tag string, options option.RuleSet) (*LocalRuleSet, error) {
	ruleSet := &LocalRuleSet{
		ctx:          ctx,
		logger:       logger,
		tag:          tag,
		providerType: options.Type,
		fileFormat:   options.Format,
	}
	if options.Type == C.RuleSetTypeInline {
		if len(options.InlineOptions.Rules) == 0 {
			return nil, E.New("empty inline rule-set")
		}
		err := ruleSet.reloadRules(options.InlineOptions.Rules, options.Format)
		if err != nil {
			return nil, err
		}
	} else {
		filePath := filemanager.BasePath(ctx, strings.ReplaceAll(options.LocalOptions.Path, C.RuleSetTagPlaceholder, tag))
		filePath, _ = filepath.Abs(filePath)
		err := ruleSet.reloadFile(filePath)
		if err != nil {
			return nil, err
		}
		ruleSet.path = filePath
	}
	return ruleSet, nil
}

func (s *LocalRuleSet) Name() string {
	return s.tag
}

func (s *LocalRuleSet) String() string {
	return s.loadContent().String()
}

func (s *LocalRuleSet) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	return nil
}

func (s *LocalRuleSet) reloadFile(path string) error {
	setFile, err := filemanager.Open(s.ctx, path)
	if err != nil {
		return err
	}
	defer setFile.Close()
	plainRuleSet, contentFormat, err := convertor.Read(setFile, s.fileFormat)
	if err != nil {
		return err
	}
	return s.reloadRules(plainRuleSet.Rules, contentFormat)
}

func (s *LocalRuleSet) reloadRules(headlessRules []option.HeadlessRule, contentFormat string) error {
	rules := make([]adapter.HeadlessRule, len(headlessRules))
	var err error
	for i, ruleOptions := range headlessRules {
		rules[i], err = NewHeadlessRule(s.ctx, ruleOptions)
		if err != nil {
			return E.Cause(err, "parse rule_set.rules.[", i, "]")
		}
	}
	metadata := buildRuleSetMetadata(headlessRules)
	err = validateRuleSetMetadataUpdate(s.ctx, s.tag, metadata)
	if err != nil {
		return err
	}
	ipCIDRExport := emptyRuleSetIPCIDRExport
	if metadata.ContainsIPCIDRRule {
		ipCIDRExport = buildRuleSetIPCIDRExport(headlessRules)
	}
	s.access.Lock()
	s.content.Store(&ruleSetContent{rules: rules, metadata: metadata})
	s.ipCIDRExport = ipCIDRExport
	s.contentFormat = contentFormat
	s.updatedAt = time.Now()
	s.revision++
	callbacks := s.callbacks.Array()
	s.access.Unlock()
	for _, callback := range callbacks {
		callback(s)
	}
	return nil
}

func (s *LocalRuleSet) Metadata() adapter.RuleSetMetadata {
	return s.loadContent().metadata
}

func (s *LocalRuleSet) ProviderSnapshot() adapter.RuleSetProviderSnapshot {
	s.access.RLock()
	snapshot := adapter.RuleSetProviderSnapshot{
		Type:      s.providerType,
		Format:    s.contentFormat,
		UpdatedAt: s.updatedAt,
		Revision:  s.revision,
	}
	export := s.ipCIDRExport
	s.access.RUnlock()
	snapshot.IPCIDR = export.snapshot()
	return snapshot
}

func (s *LocalRuleSet) ProviderRevision() uint64 {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.revision
}

func (s *LocalRuleSet) ExtractIPSet() []*netipx.IPSet {
	return common.FlatMap(s.loadContent().rules, extractIPSetFromRule)
}

func (s *LocalRuleSet) IncRef() {
	s.refs.Add(1)
}

func (s *LocalRuleSet) DecRef() {
	if s.refs.Add(-1) < 0 {
		panic("rule-set: negative refs")
	}
}

func (s *LocalRuleSet) Cleanup() {
	s.access.Lock()
	defer s.access.Unlock()
	if s.refs.Load() == 0 {
		s.content.Store(&ruleSetContent{metadata: s.loadContent().metadata})
	}
}

func (s *LocalRuleSet) RegisterCallback(callback adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	s.access.Lock()
	defer s.access.Unlock()
	return s.callbacks.PushBack(callback)
}

func (s *LocalRuleSet) UnregisterCallback(element *list.Element[adapter.RuleSetUpdateCallback]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.callbacks.Remove(element)
}

func (s *LocalRuleSet) Close() error {
	s.access.Lock()
	s.content.Store(&ruleSetContent{metadata: s.loadContent().metadata})
	s.access.Unlock()
	return nil
}

func (s *LocalRuleSet) Match(metadata *adapter.InboundContext) bool {
	return s.loadContent().Match(metadata)
}

func (s *LocalRuleSet) loadContent() *ruleSetContent {
	content := s.content.Load()
	if content == nil {
		return &emptyRuleSetContent
	}
	return content
}

func (s *LocalRuleSet) updateOnce() {
	if err := s.reloadFile(s.path); err != nil {
		s.logger.Error(E.Cause(err, "reload rule-set ", s.tag))
	} else {
		s.Cleanup()
	}
}
