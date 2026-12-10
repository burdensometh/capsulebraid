package capture

import (
	"fmt"

	"capsulebraid/wire"
)

func (c *compiler) node(local *compileScope, channels uint16, n Node, depth int) (wire.ItemKind, uint8, []byte, error) {
	if n.Extension != nil {
		value, err := n.Extension.encode()
		return wire.ItemKind(n.Extension.Type), wire.OptionalItem, value, err
	}
	var kind wire.ItemKind
	var flags uint8
	var body []byte
	var err error
	switch {
	case n.Anchor != nil:
		kind = wire.Clock
		body, err = c.anchor(local, *n.Anchor)
	case n.Band != nil:
		kind = wire.Sideband
		body, err = c.band(local, channels, *n.Band)
	case n.Sample != nil:
		kind = wire.Sample
		body, err = c.sample(local, *n.Sample)
	case n.Group != nil:
		kind = wire.Group
		body, err = c.group(local, channels, *n.Group, depth)
	case n.Marker != nil:
		kind = wire.Marker
		body = []byte(*n.Marker)
		_, err = wire.MarkerText(body)
	case n.Inherit != nil:
		if depth == 0 {
			err = fmt.Errorf("sideband inheritance is only available inside a group")
			break
		}
		kind = wire.Inherit
		flags = wire.OptionalItem
		err = c.inherit(local)
	}
	return kind, flags, body, err
}

func (c *compiler) anchor(local *compileScope, a wire.Anchor) ([]byte, error) {
	body, err := a.Encode()
	if err != nil {
		return nil, err
	}
	if err := local.clock.Define(a, wire.Origin{}); err != nil {
		return nil, err
	}
	return body, nil
}

func (c *compiler) band(local *compileScope, channels uint16, b wire.Band) ([]byte, error) {
	if b.Channel > channels {
		return nil, fmt.Errorf("sideband channel %d exceeds declared channel count", b.Channel)
	}
	if previous, ok := local.effectiveBand(b.Channel); ok && previous.Revision >= b.Revision {
		return nil, fmt.Errorf("sideband revision did not advance on channel %d", b.Channel)
	}
	body, err := b.Encode()
	if err != nil {
		return nil, err
	}
	if local.bands == nil {
		local.bands = make(map[uint16]wire.Band)
	}
	local.bands[b.Channel] = b
	return body, nil
}

func (c *compiler) inherit(local *compileScope) error {
	local.inherit = true
	return nil
}

func (c *compiler) sample(local *compileScope, s Sample) ([]byte, error) {
	v, err := s.value()
	if err != nil {
		return nil, err
	}
	b, found := local.effectiveBand(v.Channel)
	if !found || b.Encoding != v.Encoding {
		return nil, fmt.Errorf("sample has no matching sideband on channel %d", v.Channel)
	}
	if _, err := local.clock.Resolve(v.Clock, v.Tick); err != nil {
		return nil, err
	}
	if err := c.samples.Take(); err != nil {
		return nil, err
	}
	return v.Encode()
}

func (c *compiler) group(parent *compileScope, channels uint16, g Group, depth int) ([]byte, error) {
	if depth >= c.limits.Depth {
		return nil, wire.FormatError(wire.ResourceLimit, "group nesting exceeds configured depth")
	}
	if _, exists := parent.groups[g.ID]; exists {
		return nil, fmt.Errorf("group %d occurs more than once within its parent", g.ID)
	}
	if parent.groups == nil {
		parent.groups = make(map[uint32]struct{})
	}
	parent.groups[g.ID] = struct{}{}
	clock, err := parent.clock.Enter(g.Origin)
	if err != nil {
		return nil, err
	}
	defer clock.Close()
	child := &compileScope{clock: clock, parent: parent}
	body, err := c.scope(child, channels, g.Items, depth+1)
	if err != nil {
		return nil, err
	}
	return g.GroupHeader.Encode(body)
}
