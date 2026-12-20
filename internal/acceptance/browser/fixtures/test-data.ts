export const urls = {
  app: "https://app.localhost.pomerium.io:8443",

  authenticate: "https://authenticate.localhost.pomerium.io:8443",

  /** Application open to the engineering group */
  reports: "https://reports.localhost.pomerium.io:8443",

  /** Application open to the admins group */
  finance: "https://finance.localhost.pomerium.io:8443",

  /** Grafana, which signs people in from the Pomerium assertion */
  grafana: "https://grafana.localhost.pomerium.io:8443",

  /** Application whose Keycloak client asks for consent */
  partner: "https://partner.localhost.pomerium.io:8443",

  /** Applications behind the pomerium-reload instance */
  reloadTeam: "https://reload-team.localhost.pomerium.io:8444",
  reloadOther: "https://reload-other.localhost.pomerium.io:8444",

  /** Applications behind the pomerium-session instance */
  sessionHome: "https://session-home.localhost.pomerium.io:8445",
  sessionNews: "https://session-news.localhost.pomerium.io:8445",
  sessionTeam: "https://session-team.localhost.pomerium.io:8445",
  sessionArchive: "https://session-archive.localhost.pomerium.io:8445",

  /** Public host whose overlapping routes lead to different applications */
  routes: "https://routes.localhost.pomerium.io:8443",

  /** Application whose route names no port */
  anyPort: "https://anyport.localhost.pomerium.io:8443",

  /** Application that calls the API host, and the API host */
  dashboard: "https://dashboard.localhost.pomerium.io:8443",
  api: "https://api.localhost.pomerium.io:8443",

  /** Application that needs an enrolled device */
  device: "https://device.localhost.pomerium.io:8443",

  /** Direct access to the upstream request journal, bypassing Pomerium */
  journal: "http://localhost:8081/_requests",

  /** Direct control of the outage application */
  outage: "http://localhost:8081/_outage",

  mtls: "https://mtls.localhost.pomerium.io:8443",

  keycloak: "http://keycloak.localhost.pomerium.io:8080",
};
