// Package api is the HTTP contract between mongoauth serve and its clients.
package api

const (
	// DiscoveryPath answers Discovery without authentication.
	DiscoveryPath = "/.well-known/mongoauth"
	// AccessPath answers Access for the Bearer token.
	AccessPath = "/v1/access"
	// ConnectPath upgrades to MongoDB's wire protocol for the profile in ProfileParam.
	ConnectPath  = "/v1/connect"
	ProfileParam = "profile"
	// Protocol is the Upgrade token of ConnectPath.
	Protocol = "mongodb"
)

// Discovery is the body of GET DiscoveryPath.
type Discovery struct {
	// URL is serve's base URL as the request reached it.
	URL      string `json:"url"`
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	// DetailsType is the authorization_details type a token's rows must have.
	DetailsType string `json:"details_type"`
	// CLIClientID is the public client a person's browser login uses; empty when serve sets none.
	CLIClientID string `json:"cli_client_id,omitempty"`
	// Databases are public so that a client can offer or check a write:<db> request before it has a token.
	Databases  []string `json:"databases"`
	AccessHelp string   `json:"access_help,omitempty"`
}

// Access is the profiles the token may open. While one of them is temporarily unavailable the answer
// is a 503 Error instead.
type Access struct {
	Profiles []string `json:"profiles"`
}

// Error is the body of every refusal.
type Error struct {
	Error string `json:"error"`
}
