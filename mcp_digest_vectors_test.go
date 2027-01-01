// SPDX-License-Identifier: Apache-2.0

package capability_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"testing"
)

type mcpDigestDescriptor struct {
	Name        string
	Description string
	InputSchema json.RawMessage
}

// The MCP digest vectors are shared with the agent's frozen canonical digest
// specification so registration, review and runtime discovery agree on the
// reviewed snapshot digest algorithm.
func canonicalDigestBytes(t *testing.T, value any) []byte {
	t.Helper()
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatalf("encode canonical: %v", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func canonicalSchemaBytes(t *testing.T, raw string) json.RawMessage {
	t.Helper()
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode schema: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		t.Fatalf("trailing schema data")
	}
	return canonicalDigestBytes(t, value)
}

func digestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func sharedToolDigest(t *testing.T, desc mcpDigestDescriptor) string {
	t.Helper()
	payload := canonicalDigestBytes(t, struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"input_schema"`
	}{Name: desc.Name, Description: desc.Description, InputSchema: canonicalSchemaBytes(t, string(desc.InputSchema))})
	return digestHex(payload)
}

func sharedSnapshotDigest(t *testing.T, instructions string, tools []mcpDigestDescriptor) string {
	t.Helper()
	sorted := append([]mcpDigestDescriptor(nil), tools...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	type entry struct {
		Name   string `json:"name"`
		Digest string `json:"digest"`
	}
	entries := make([]entry, 0, len(sorted))
	for _, desc := range sorted {
		entries = append(entries, entry{Name: desc.Name, Digest: sharedToolDigest(t, desc)})
	}
	payload := canonicalDigestBytes(t, struct {
		Instructions string  `json:"instructions"`
		Tools        []entry `json:"tools"`
	}{Instructions: instructions, Tools: entries})
	return digestHex(payload)
}

func TestMCPDigestVectorsSharedFixture(t *testing.T) {
	v1 := mcpDigestDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)}
	v2 := mcpDigestDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"properties": {"q": {"type": "string"}}, "type": "object"}`)}
	v3 := mcpDigestDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"number","default":1.0}}}`)}
	v4 := mcpDigestDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"number","default":1}}}`)}
	other := mcpDigestDescriptor{Name: "lookup", Description: "Look up", InputSchema: json.RawMessage(`{"type":"object"}`)}
	wantTools := []string{
		"sha256:7e657a4958c540e7c242dbb827137799d585f26d38596d671e0c87fc974ceb40",
		"sha256:7e657a4958c540e7c242dbb827137799d585f26d38596d671e0c87fc974ceb40",
		"sha256:758c137a4e41150251146106699f6862e4d25e233733b9e68a271a3ecfa381b0",
		"sha256:6a599c9c91a13ec683eb32a2555408f2bcbcd1e18a428f17093def3e816aff70",
		"sha256:e3b00300bddc1c88d1b3f62ab0fb2b9aaa9ec07aad1089b0ae486351415341b1",
	}
	for index, desc := range []mcpDigestDescriptor{v1, v2, v3, v4, other} {
		if got := sharedToolDigest(t, desc); got != wantTools[index] {
			t.Fatalf("tool vector %d = %s, want %s", index+1, got, wantTools[index])
		}
	}
	wantSnapshots := []string{
		"sha256:f14ca3c7aaa59fe788819cc12c7a1eeeab40f0f0177d33cd76ad12c14cb43880",
		"sha256:f14ca3c7aaa59fe788819cc12c7a1eeeab40f0f0177d33cd76ad12c14cb43880",
		"sha256:b0742af9a980da0b9fa74e5f7acce2cd73be072442811bf25d0c1d10e84c3f34",
		"sha256:e65972eefcfe7be4a7dbde164975c34080da7e166becdb8f65dcd26b4771da8d",
	}
	gotSnapshots := []string{
		sharedSnapshotDigest(t, "Be helpful.", []mcpDigestDescriptor{v1, other}),
		sharedSnapshotDigest(t, "Be helpful.", []mcpDigestDescriptor{other, v1}),
		sharedSnapshotDigest(t, "Be careful.", []mcpDigestDescriptor{v1, other}),
		sharedSnapshotDigest(t, "Be helpful.", []mcpDigestDescriptor{v1}),
	}
	for index, got := range gotSnapshots {
		if got != wantSnapshots[index] {
			t.Fatalf("snapshot vector S%d = %s, want %s", index+1, got, wantSnapshots[index])
		}
	}
}
