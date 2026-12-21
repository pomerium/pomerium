local Routes(mode, idp, dns_suffix) =
  [
    {
      from: 'https://mock-idp.localhost.pomerium.io',
      to: 'http://mock-idp' + dns_suffix + ':8024',
      allow_public_unauthenticated_access: true,
      preserve_host_header: true,
    },
    // specify https upstream by IP address
    {
      from: 'https://httpdetails-ip-address.localhost.pomerium.io',
      to: 'https://172.20.0.50:8443',
      allow_public_unauthenticated_access: true,
    },
    // overlapping downstream mTLS
    {
      from: 'https://client-cert-overlap.localhost.pomerium.io',
      to: 'http://trusted-httpdetails' + dns_suffix + ':8080',
      path: '/ca1',
      tls_downstream_client_ca: std.base64(importstr '../files/downstream-ca-1.pem'),
      allow_any_authenticated_user: true,
    },
    {
      from: 'https://client-cert-overlap.localhost.pomerium.io',
      to: 'http://trusted-httpdetails' + dns_suffix + ':8080',
      path: '/ca2',
      tls_downstream_client_ca: std.base64(importstr '../files/downstream-ca-2.pem'),
      allow_any_authenticated_user: true,
    },
    // authorization policy
    {
      from: 'https://restricted-httpdetails.localhost.pomerium.io',
      to: 'http://trusted-httpdetails' + dns_suffix + ':8080',
      allow_any_authenticated_user: true,
      pass_identity_headers: true,
    },
    {
      from: 'https://httpdetails.localhost.pomerium.io',
      prefix: '/by-domain',
      to: 'http://trusted-httpdetails' + dns_suffix + ':8080',
      allowed_domains: ['dogs.test'],
      pass_identity_headers: true,
    },
    // round robin load balancer
    {
      from: 'https://httpdetails.localhost.pomerium.io',
      to: [
        'http://trusted-1-httpdetails' + dns_suffix + ':8080',
        'http://trusted-2-httpdetails' + dns_suffix + ':8080',
        'http://trusted-3-httpdetails' + dns_suffix + ':8080',
      ],
      prefix: '/round-robin',
      allow_any_authenticated_user: true,
      load_balancing_policy: 'ROUND_ROBIN',
    },
    // ring hash load balancer
    {
      from: 'https://httpdetails.localhost.pomerium.io',
      to: [
        'http://trusted-1-httpdetails' + dns_suffix + ':8080',
        'http://trusted-2-httpdetails' + dns_suffix + ':8080',
        'http://trusted-3-httpdetails' + dns_suffix + ':8080',
      ],
      prefix: '/ring-hash',
      allow_any_authenticated_user: true,
      load_balancing_policy: 'RING_HASH',
    },
    // maglev load balancer
    {
      from: 'https://httpdetails.localhost.pomerium.io',
      to: [
        'http://trusted-1-httpdetails' + dns_suffix + ':8080',
        'http://trusted-2-httpdetails' + dns_suffix + ':8080',
        'http://trusted-3-httpdetails' + dns_suffix + ':8080',
      ],
      prefix: '/maglev',
      allow_any_authenticated_user: true,
      load_balancing_policy: 'MAGLEV',
    },
    // catch-all
    {
      from: 'https://httpdetails.localhost.pomerium.io',
      to: 'http://trusted-httpdetails' + dns_suffix + ':8080',
      allow_public_unauthenticated_access: true,
      pass_identity_headers: true,
    },
  ] + if mode == 'multi' then [
    {
      from: 'https://authenticate.localhost.pomerium.io',
      to: 'https://pomerium-authenticate',
      allow_public_unauthenticated_access: true,
      tls_skip_verify: true,
    },
  ] else [];

{
  Routes: Routes,
}
