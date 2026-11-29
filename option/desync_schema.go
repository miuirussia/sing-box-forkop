package option

import (
	"github.com/sagernet/sing-box/schema"
	"reflect"
)

func (o DesyncOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[desyncOptionsJSON]()); err != nil {
		return nil, err
	}
	object.Properties.Put("mode", schema.StringEnum(DesyncModes...))
	object.Properties.Put("preset", schema.StringEnum(append([]string{""}, DesyncPresets...)...))
	object.Properties.Put("udp_mode", schema.StringEnum("none", "quic", "stun", "auto"))
	object.Properties.Put("fooling", schema.StringEnum(DesyncFoolingMethods...))
	object.Properties.Put("fake_placement", schema.StringEnum("", "before", "between", "before_between"))
	object.Properties.Put("fake_tls_template", schema.StringEnum("", "original", "compact"))
	object.Properties.Put("hostfake_mode", schema.StringEnum("", "legacy", "replace"))
	minFake, maxFake := int64(0), uint64(60000)
	object.Properties.Put("fake_tls_size", &schema.Node{Type: "integer", Minimum: &minFake, Maximum: &maxFake})
	for key, bounds := range map[string][2]int64{"repeats": {1, 16}, "udp_repeats": {1, 16}, "ttl": {1, 255}, "udp_ttl": {1, 255}, "seqovl": {0, 4096}, "wscale": {0, 14}, "wsize": {0, 65535}, "ipfrag": {0, 65512}, "udplen": {0, 64000}, "quic_repeats": {0, 16}} {
		min, max := bounds[0], uint64(bounds[1])
		object.Properties.Put(key, &schema.Node{Type: "integer", Minimum: &min, Maximum: &max})
	}
	if chain, ok := object.Properties.Get("chain"); ok {
		minimum, maximum := uint64(1), uint64(8)
		chain.MinItems, chain.MaxItems = &minimum, &maximum
	}
	if pool, ok := object.Properties.Get("fake_sni_pool"); ok {
		maximum := uint64(64)
		pool.MaxItems = &maximum
	}
	return object, nil
}

func (o DesyncAdaptiveOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[desyncAdaptiveJSON]()); err != nil {
		return nil, err
	}
	for key, bounds := range map[string][2]int64{"max_attempts": {1, 8}, "max_concurrent": {1, 16}, "max_entries": {16, 16384}, "max_buffer": {512, 65536}} {
		min, max := bounds[0], uint64(bounds[1])
		object.Properties.Put(key, &schema.Node{Type: "integer", Minimum: &min, Maximum: &max})
	}
	return object, nil
}

func (s DesyncStage) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[desyncStageJSON]()); err != nil {
		return nil, err
	}
	object.Required = []string{"kind"}
	object.Properties.Put("kind", schema.StringEnum(desyncChainKinds...))
	object.Properties.Put("blob", schema.StringEnum("", "fake_default_tls", "reasm_data", "0x00000000"))
	object.Properties.Put("ip_id", schema.StringEnum("", "rnd"))
	object.Properties.Put("ip_autottl", &schema.Node{Type: "string", Pattern: desyncChainAutoTTL.String()})
	for key, bounds := range map[string][2]int64{"seqovl": {0, 65535}, "repeats": {0, 16}, "ip_ttl": {0, 255}, "tcp_seq": {-2147483648, 2147483647}, "tcp_ack": {-2147483648, 2147483647}, "tcp_ts": {-2147483648, 2147483647}} {
		min, max := bounds[0], uint64(bounds[1])
		object.Properties.Put(key, &schema.Node{Type: "integer", Minimum: &min, Maximum: &max})
	}
	return object, nil
}
