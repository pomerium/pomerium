package httputil

import (
	"github.com/gorilla/mux"

	"github.com/pomerium/pomerium/pkg/endpoints"
)

// NewRouter returns a new router instance.
func NewRouter() *mux.Router {
	return mux.NewRouter()
}

// DashboardSubrouter returns the .pomerium sub router.
func DashboardSubrouter(parent *mux.Router) *mux.Router {
	return parent.PathPrefix(endpoints.PathPomeriumDashboard).Subrouter()
}
