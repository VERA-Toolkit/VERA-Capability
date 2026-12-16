// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"context"
	"errors"
	"testing"

	capability "github.com/VERA-Toolkit/VERA-Capability"
)

// Pure, database-free checks that still run when VERA_TEST_PG_DSN is unset.
func TestPublicValidationWithoutDatabase(t *testing.T) {
	ctx := context.Background()

	if _, err := capability.Open(ctx, "  "); err == nil || !isInvalidInput(err) {
		t.Fatalf("Open with blank DSN error = %v, want ErrInvalidInput", err)
	}
	if _, err := capability.NewMigrator(""); err == nil || !isInvalidInput(err) {
		t.Fatalf("NewMigrator with blank DSN error = %v, want ErrInvalidInput", err)
	}
	if got := capability.ToolSubKey("read_file"); got != "tool:read_file" {
		t.Fatalf("ToolSubKey = %q", got)
	}
	if capability.SubKeyPrefix != "tool:" || capability.MaxRevocationReasonBytes != 1024 {
		t.Fatalf("unexpected first-slice constants")
	}
	if capability.RoleRegistrar != "capability-registrar" || capability.RoleReviewer != "capability-reviewer" ||
		capability.RoleGrantor != "capability-grantor" || capability.RoleRevoker != "capability-revoker" {
		t.Fatalf("unexpected governance role names")
	}
}

func isInvalidInput(err error) bool {
	return errors.Is(err, capability.ErrInvalidInput)
}
