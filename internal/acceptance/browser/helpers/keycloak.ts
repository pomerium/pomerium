import { APIRequestContext, APIResponse } from "@playwright/test";
import { urls } from "../fixtures/test-data.js";

/** Call the Keycloak admin API of the acceptance realm. */
export async function keycloakAdmin(
  request: APIRequestContext,
  method: string,
  path: string,
  data?: object
): Promise<APIResponse> {
  const login = await request.post(
    `${urls.keycloak}/realms/master/protocol/openid-connect/token`,
    {
      form: {
        grant_type: "password",
        client_id: "admin-cli",
        username: "admin",
        password: "admin",
      },
      failOnStatusCode: true,
    }
  );
  const { access_token } = await login.json();
  return request.fetch(`${urls.keycloak}/admin/realms/pomerium-e2e${path}`, {
    method,
    data,
    headers: { Authorization: `Bearer ${access_token}` },
    failOnStatusCode: true,
  });
}

/** Change some fields of a Keycloak user. */
export async function updateKeycloakUser(request: APIRequestContext, id: string, changes: object) {
  const current = await (await keycloakAdmin(request, "GET", `/users/${id}`)).json();
  await keycloakAdmin(request, "PUT", `/users/${id}`, { ...current, ...changes });
}
