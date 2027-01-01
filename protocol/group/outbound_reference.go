package group

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func bindGroupReferences(ctx context.Context, references []option.OutboundReference) ([]string, error) {
	tags := make([]string, len(references))
	seen := make(map[string]bool, len(references))
	for i, reference := range references {
		key := reference.Tag + "\x00" + string(reference.Parameters)
		if seen[key] {
			return nil, E.New("duplicate tag: ", reference.Tag)
		}
		seen[key] = true
		if err := adapter.BindOutboundReference(ctx, reference, &tags[i]); err != nil {
			return nil, err
		}
	}
	return tags, nil
}
