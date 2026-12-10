package capture

import (
	"context"
	"fmt"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

type compiler struct {
	ctx     context.Context
	limits  wire.Limits
	clocks  *timeline.Book
	items   wire.Counter
	samples wire.Counter
}

func newCompiler(ctx context.Context, limits wire.Limits) *compiler {
	return &compiler{
		ctx: ctx, limits: limits,
		clocks:  timeline.NewBook(limits.Clocks),
		items:   wire.NewCounter("nested item", limits.Items),
		samples: wire.NewCounter("sample", limits.Samples),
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
			body, err = c.control(s.ID, s.Device.Channels, r)
		case "calibration", "calibrate", "calib":
			kind = wire.CalibrationRecord
			body, err = c.calibrationRecord(s.ID, s.Device.Channels, r)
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

func (c *compiler) control(stream uint32, channels uint16, r Record) ([]byte, error) {
	var result []byte
	if len(r.Anchors) > 0 {
		// Legacy clock-by-clock control update: one Clock item per anchor,
		// committed as one persistent book transaction. This path and its
		// byte layout are unchanged for old manifests.
		tx := c.clocks.Begin(stream)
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
	}

	groups := append([]CalibrationGroup(nil), r.CalibrationGroups...)
	groups = append(groups, r.Calibrations...)
	for _, node := range r.Items {
		group := node.CalibrationNode()
		if group == nil {
			return nil, fmt.Errorf("control record accepts clock anchors and calibration groups only")
		}
		groups = append(groups, *group)
	}
	encoded, err := c.appendCalibrationGroups(channels, groups)
	if err != nil {
		return nil, err
	}
	result = append(result, encoded...)
	// Register the member anchors in the compiler's validation clock book so
	// later data records may reference the pair's clock IDs. This book is
	// compile-only; the decoder rebuilds calibration state from the wire.
	if err := c.registerCalibrationClocks(stream, groups); err != nil {
		return nil, err
	}

	if len(r.Anchors) == 0 && len(groups) == 0 {
		return nil, fmt.Errorf("control record needs anchors or calibration groups")
	}
	return result, nil
}

// calibrationRecord compiles a record whose sole purpose is one or more
// atomic calibration groups. It is emitted with the calibration record kind
// so the existing fragment/control pipeline carries it.
func (c *compiler) calibrationRecord(stream uint32, channels uint16, r Record) ([]byte, error) {
	groups := append([]CalibrationGroup(nil), r.CalibrationGroups...)
	groups = append(groups, r.Calibrations...)
	for _, node := range r.Items {
		group := node.CalibrationNode()
		if group == nil {
			return nil, fmt.Errorf("calibration record accepts calibration groups only")
		}
		groups = append(groups, *group)
	}
	if len(groups) == 0 {
		return nil, fmt.Errorf("calibration record needs at least one calibration group")
	}
	body, err := c.appendCalibrationGroups(channels, groups)
	if err != nil {
		return nil, err
	}
	if err := c.registerCalibrationClocks(stream, groups); err != nil {
		return nil, err
	}
	return body, nil
}

// registerCalibrationClocks installs group member anchors into the
// compiler's per-stream validation book as ordinary root clock bindings.
func (c *compiler) registerCalibrationClocks(stream uint32, groups []CalibrationGroup) error {
	if len(groups) == 0 {
		return nil
	}
	tx := c.clocks.Begin(stream)
	for _, group := range groups {
		for _, member := range group.Members {
			anchor, err := member.AnchorValue()
			if err != nil {
				return err
			}
			if err := tx.Set(anchor, wire.Origin{}); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (c *compiler) appendCalibrationGroups(channels uint16, groups []CalibrationGroup) ([]byte, error) {
	var result []byte
	for _, group := range groups {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		if err := c.items.Take(); err != nil {
			return nil, err
		}
		body, err := c.calibrationGroupBody(channels, group)
		if err != nil {
			return nil, err
		}
		encoded, err := c.append(result, wire.Calibration, 0, body)
		if err != nil {
			return nil, err
		}
		result = encoded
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
	clock  *timeline.Scope
	bands  map[uint16]wire.Band
	groups map[uint32]struct{}
}

func (c *compiler) scope(local *compileScope, channels uint16, nodes []Node, depth int) ([]byte, error) {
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
