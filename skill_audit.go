// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
	"github.com/jackc/pgx/v5"
)

// AuditEvent is the unified contracts metadata-only governance/runtime audit
// record. It contains no manifest, source, file, condition or review body.
type AuditEvent = contracts.AuditEvent

// AuditSink is the unified contracts audit seam. A nil sink makes skill
// governance fail closed before any fact is written: skill facts and their
// durable audit intent must commit together.
type AuditSink = contracts.AuditSink

// WithAuditSink injects the single durable audit sink. Governance writes for
// skill facts reject when it is absent; tool governance keeps its v2 path.
func WithAuditSink(sink AuditSink) Option {
	return func(s *Store) error {
		if sink == nil {
			return invalidInput("WithAuditSink requires a non-nil sink")
		}
		s.audit = sink
		return nil
	}
}

func (s *Store) requireAuditSink() error {
	if s == nil || s.audit == nil {
		return ErrAuditSinkRequired
	}
	return nil
}

// skillAuditEventID returns a deterministic RFC-4122-shaped idempotency key for
// one governance audit intent. The same fact replay maps to the same event id.
func skillAuditEventID(event, targetKind, targetID string) string {
	sum := sha256.Sum256([]byte("vera-skill-audit\x00" + event + "\x00" + targetKind + "\x00" + targetID))
	buf := make([]byte, 16)
	copy(buf, sum[:16])
	buf[6] = (buf[6] & 0x0f) | 0x50
	buf[8] = (buf[8] & 0x3f) | 0x80
	h := hex.EncodeToString(buf)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func governanceAuditIntent(now time.Time, event contracts.AuditEvent) contracts.AuditEvent {
	if event.EventID == "" {
		event.EventID = skillAuditEventID(event.Event, event.TargetKind, event.TargetID)
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = now
	}
	if event.Kind == "" {
		event.Kind = "skill"
	}
	return event
}

func denialAuditEvent(event contracts.AuditEvent) contracts.AuditEvent {
	event.EventID = ""
	event.OccurredAt = time.Time{}
	if event.Kind == "" {
		event.Kind = "skill"
	}
	return event
}

func ensureSkillOutbox(ctx context.Context, tx pgx.Tx, event contracts.AuditEvent) error {
	if event.EventID == "" || event.OccurredAt.IsZero() {
		return errors.New("capability: skill audit intent requires event_id and occurred_at")
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("capability: encode skill audit intent: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO capability.skill_audit_outbox (event_id, event, created_at)
		 VALUES ($1::uuid, $2::jsonb, $3) ON CONFLICT (event_id) DO NOTHING`,
		event.EventID, encoded, event.OccurredAt); err != nil {
		return fmt.Errorf("capability: persist skill audit intent: %w", err)
	}
	return nil
}

type pendingAuditIntent struct {
	eventID   string
	encoded   []byte
	createdAt time.Time
}

// FlushSkillAudit delivers every durable audit intent to the single sink and
// records an append-only delivery receipt. Delivery is idempotent across
// retries and process restarts because every intent carries a fixed event id
// and timestamp; the sink treats a duplicate signal as already recorded.
func (s *Store) FlushSkillAudit(ctx context.Context) error {
	if err := s.requireAuditSink(); err != nil {
		return err
	}
	pending, err := s.readPendingAuditIntents(ctx)
	if err != nil {
		return err
	}
	for _, item := range pending {
		var event contracts.AuditEvent
		if err := json.Unmarshal(item.encoded, &event); err != nil {
			return fmt.Errorf("capability: decode skill audit intent %s: %w", item.eventID, err)
		}
		if event.EventID == "" {
			event.EventID = item.eventID
		}
		if event.OccurredAt.IsZero() {
			event.OccurredAt = item.createdAt
		}
		if err := s.audit.Emit(ctx, event); err != nil {
			return fmt.Errorf("%w: %v", ErrAuditDeliveryPending, err)
		}
		if _, err := s.pool.Exec(ctx,
			`INSERT INTO capability.skill_audit_delivered (event_id, delivered_at)
			 VALUES ($1::uuid, $2) ON CONFLICT (event_id) DO NOTHING`,
			item.eventID, s.now()); err != nil {
			return fmt.Errorf("capability: record skill audit delivery: %w", err)
		}
	}
	return nil
}

func (s *Store) readPendingAuditIntents(ctx context.Context) ([]pendingAuditIntent, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT o.event_id::text, o.event, o.created_at
		   FROM capability.skill_audit_outbox o
		   LEFT JOIN capability.skill_audit_delivered d ON d.event_id = o.event_id
		  WHERE d.event_id IS NULL
		  ORDER BY o.seq`)
	if err != nil {
		return nil, fmt.Errorf("capability: read pending skill audit intents: %w", err)
	}
	defer rows.Close()
	var pending []pendingAuditIntent
	for rows.Next() {
		var item pendingAuditIntent
		if err := rows.Scan(&item.eventID, &item.encoded, &item.createdAt); err != nil {
			return nil, fmt.Errorf("capability: scan skill audit intent: %w", err)
		}
		pending = append(pending, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("capability: read pending skill audit intents: %w", err)
	}
	return pending, nil
}

func (s *Store) emitGovernanceAudit(ctx context.Context, event contracts.AuditEvent) error {
	if s == nil || s.audit == nil {
		return ErrAuditSinkRequired
	}
	return s.audit.Emit(ctx, event)
}
