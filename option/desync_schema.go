package option

import (
	"reflect"

	"github.com/sagernet/sing-box/schema"
)

func (o DesyncOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[desyncOptionsJSON]()); err != nil {
		return nil, err
	}
	object.Properties.Put("preset", schema.StringEnum(DesyncPresets...))
	if profiles, ok := object.Properties.Get("profiles"); ok {
		maximum := uint64(32)
		profiles.MaxItems = &maximum
	}
	return object, nil
}

func (o DesyncAdaptiveOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[desyncAdaptiveJSON]()); err != nil {
		return nil, err
	}
	for key, bounds := range map[string][2]int64{"max_attempts": {1, 8}, "max_concurrent": {1, 16}, "max_entries": {16, 16384}, "max_buffer": {512, 65536}, "verify_bytes": {1024, 1048576}} {
		min, max := bounds[0], uint64(bounds[1])
		object.Properties.Put(key, &schema.Node{Type: "integer", Minimum: &min, Maximum: &max})
	}
	for _, key := range []string{"candidates", "programs"} {
		if node, ok := object.Properties.Get(key); ok {
			maximum := uint64(32)
			node.MaxItems = &maximum
		}
	}
	return object, nil
}

func (o DesyncSocketOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	type socketJSON DesyncSocketOptions
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[socketJSON]()); err != nil {
		return nil, err
	}
	for key, bounds := range map[string][2]int64{"wsize": {0, 65535}, "wscale": {0, 14}, "syn_ttl": {0, 255}} {
		minimum, maximum := bounds[0], uint64(bounds[1])
		object.Properties.Put(key, &schema.Node{Type: "integer", Minimum: &minimum, Maximum: &maximum})
	}
	return object, nil
}

func (o DesyncCandidate) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	type candidateJSON DesyncCandidate
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[candidateJSON]()); err != nil {
		return nil, err
	}
	object.Required = []string{"profiles"}
	if profiles, ok := object.Properties.Get("profiles"); ok {
		maximum := uint64(32)
		profiles.MaxItems = &maximum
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
	return object, nil
}

func (p DesyncProfile) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	object := schema.StrictObject()
	if err := builder.FlattenStruct(object, reflect.TypeFor[desyncProfileJSON]()); err != nil {
		return nil, err
	}
	object.Required = []string{"network", "stages"}
	object.Properties.Put("network", schema.StringEnum("tcp", "udp"))
	if stages, ok := object.Properties.Get("stages"); ok {
		low, high := uint64(1), uint64(16)
		stages.MinItems, stages.MaxItems = &low, &high
	}
	return object, nil
}
