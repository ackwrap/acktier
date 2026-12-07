package control

import "net/http"

func (a *webAdmin) mapTraffic(w http.ResponseWriter, r *http.Request, _ webSession) {
	stats := a.server.runtimeFromRequest(r).MapTrafficStats()
	perNode := make(map[string]NodeBroadcastCounts, len(stats.PerNodeTriggers))
	for key, counts := range stats.PerNodeTriggers {
		perNode[key.String()] = counts
	}
	writeJSON(w, http.StatusOK, struct {
		MapTrafficStats
		PerNode map[string]NodeBroadcastCounts `json:"perNodeTriggers"`
	}{stats, perNode})
}
