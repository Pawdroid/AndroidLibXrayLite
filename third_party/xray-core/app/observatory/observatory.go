package observatory

import (
	"fmt"
	"net/http"
)

// IsBuiltinProbeURL matches only Android's two built-in endpoints. In particular,
// a user-supplied path, query or port must retain the original observer semantics.
func IsBuiltinProbeURL(raw string) bool {
	return raw == "https://www.gstatic.com/generate_204" || raw == "https://www.google.com/generate_204"
}

// ValidateProbeResponse applies the connected and batch probe success criteria.
// Don't treat a portal, redirect, or an unknown-length 200 as an empty response.
func ValidateProbeResponse(destination string, resp *http.Response) error {
	if !IsBuiltinProbeURL(destination) || resp.StatusCode == http.StatusNoContent ||
		(resp.StatusCode == http.StatusOK && resp.ContentLength == 0) {
		return nil
	}
	return fmt.Errorf("unexpected probe response: HTTP %d", resp.StatusCode)
}
