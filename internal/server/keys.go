package server

import (
	"net/http"
	"strings"
)

// handleKeys serves the public activation key lookup. It is intentionally
// readable without logging in so the landing page can list GVLK keys.
func (a *App) handleKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET 请求")
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	category := strings.TrimSpace(r.URL.Query().Get("category"))

	items := make([]ActivationKey, 0, len(builtinKeys))
	for _, k := range builtinKeys {
		if category != "" && !strings.EqualFold(k.Category, category) {
			continue
		}
		if q != "" && !keyMatches(k, q) {
			continue
		}
		items = append(items, k)
	}
	writeJSON(w, map[string]interface{}{
		"total": len(builtinKeys),
		"count": len(items),
		"items": items,
	})
}

// keyMatches reports whether every whitespace-separated token in q is found in
// the entry's category, product, name or key. GUIDs are only matched by longer
// tokens so short numeric queries such as "11" do not hit random GUID digits.
func keyMatches(k ActivationKey, q string) bool {
	hay := strings.ToLower(strings.Join([]string{k.Category, k.Product, k.Name, k.NameEN, k.Key}, " "))
	guid := strings.ToLower(k.GUID)
	for _, tok := range strings.Fields(q) {
		if strings.Contains(hay, tok) {
			continue
		}
		if len(tok) >= 8 && strings.Contains(guid, tok) {
			continue
		}
		return false
	}
	return true
}
