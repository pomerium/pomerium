import fs from "fs";
import path from "path";

export interface TestUser {
  /** Keycloak user ID, which Pomerium reports as the subject */
  id: string;
  username: string;
  email: string;
  password: string;
  department: string;
}

const usersFile = path.resolve(__dirname, "../../keycloak/pomerium-e2e-users-0.json");

/** The people imported into Keycloak. The export holds password hashes, so the value is repeated here. */
export const testUsers: Record<string, TestUser> = Object.fromEntries(
  JSON.parse(fs.readFileSync(usersFile, "utf-8")).users.map(
    (user: Omit<TestUser, "password" | "department"> & { attributes: { department: string[] } }) => [
      user.username,
      {
        id: user.id,
        username: user.username,
        email: user.email,
        password: "password123",
        department: user.attributes.department[0],
      },
    ]
  )
);
