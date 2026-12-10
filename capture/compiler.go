package capture

import (
	"context"
	"fmt"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

type compiler struct {
	ctx             context.Context
	limits          wire.Limits
	clocks          *timeline.Book
	items           wire.Counter
	samples         wire.Counter
	compressed      wire.Counter
	expanded        int
	compressedBytes int
}

func newCompiler(ctx context.Context, limits wire.Limits) *compiler {
	return &compiler{
		ctx: ctx, limits: limits,
		clocks:     timeline.NewBook(limits.Clocks),
		items:      wire.NewCounter("nested item", limits.Items),
		samples:    wire.NewCounter("sample", limits.Samples),
		compressed: wire.NewCounter("compressed group", limits.Depth),
	}
}

func (c *compiler) compile(s Stream, number int) ([]byte, wire.RecordKind, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, 0, err
	}
	var body []byte
	var kind wire.RecordKind
	var err error
	if number == 0 {
		kind = wire.Catalog
		body, err = c.catalog(s.Device)
	} else {
		r := s.Records[number-1]
		switch r.Kind {
		case "control":
			kind = wire.Control
			body, err = c.control(s.ID, r)
		case "data":
			kind = wire.Data
			body, err = c.data(s, r)
		default:
			err = fmt.Errorf("invalid record kind %q", r.Kind)
		}
	}
	if err != nil {
		return nil, 0, fmt.Errorf("stream %d record %d: %w", s.ID, number+1, err)
	}
	return body, kind, nil
}

func (c *compiler) catalog(d wire.Declaration) ([]byte, error) {
	if err := c.items.Take(); err != nil {
		return nil, err
	}
	body, err := d.Encode()
	if err != nil {
		return nil, err
	}
	return c.append(nil, wire.Declare, 0, body)
}

func (c *compiler) control(stream uint32, r Record) ([]byte, error) {
	if len(r.Anchors) == 0 || len(r.Items) != 0 {
		return nil, fmt.Errorf("control record needs anchors")
	}
	tx := c.clocks.Begin(stream)
	var result []byte
	for _, a := range r.Anchors {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		if err := c.items.Take(); err != nil {
			return nil, err
		}
		body, err := a.Encode()
		if err != nil {
			return nil, err
		}
		if err := tx.Set(a, wire.Origin{}); err != nil {
			return nil, err
		}
		result, err = c.append(result, wire.Clock, 0, body)
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func (c *compiler) data(s Stream, r Record) ([]byte, error) {
	if len(r.Items) == 0 || len(r.Anchors) != 0 {
		return nil, fmt.Errorf("data record needs items")
	}
	root := &compileScope{clock: c.clocks.Scope(s.ID, c.limits.Clocks)}
	defer root.clock.Close()
	return c.scope(root, s.Device.Channels, r.Items, 0)
}

type compileScope struct {
	clock             *timeline.Scope
	bands             map[uint16]wire.Band
	groups            map[uint32]struct{}
	compressionBanned bool
}

func (c *compiler) scope(local *compileScope, channels uint16, nodes []Node, depth int) ([]byte, error) {
	return c.scopeItems(local, channels, nodes, depth, true)
}

func (c *compiler) scopeItems(local *compileScope, channels uint16, nodes []Node, depth int, allowCompressed bool) ([]byte, error) {
	var encoded []byte
	for i, n := range nodes {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		if err := c.items.Take(); err != nil {
			return nil, err
		}
		if !n.single() {
			return nil, fmt.Errorf("item %d at depth %d must select one item kind", i+1, depth)
		}
		if n.Compressed != nil && (!allowCompressed || local.compressionBanned) {
			return nil, wire.FormatError(wire.CompressedCorrupt, "compressed groups cannot be nested")
		}
		kind, flags, body, err := c.node(local, channels, n, depth)
		if err == nil {
			encoded, err = c.append(encoded, kind, flags, body)
		}
		if err != nil {
			return nil, fmt.Errorf("item %d at depth %d: %w", i+1, depth, err)
		}
	}
	return encoded, nil
}

func (c *compiler) append(dst []byte, kind wire.ItemKind, flags uint8, body []byte) ([]byte, error) {
	if len(body) > c.limits.RecordBytes-wire.ItemHeaderSize ||
		len(dst) > c.limits.RecordBytes-wire.ItemHeaderSize-len(body) {
		return nil, wire.FormatError(wire.RecordLimit, "record exceeds configured byte budget")
	}
	return wire.AppendItem(dst, kind, flags, body)
}
