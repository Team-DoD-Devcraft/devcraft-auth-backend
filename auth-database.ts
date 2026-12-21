import { ConnectionString } from "mongodb-connection-string-url";

export function authDatabaseName(uri: string, environment: string | undefined) {
  let parsed: ConnectionString;
  try {
    parsed = new ConnectionString(uri);
  } catch {
    throw new Error("Invalid MongoDB connection string.");
  }

  const name = parsed.pathname.slice(1);
  const isTestDatabase =
    environment === "test" && /^devcraft_auth_test\w*$/.test(name);
  if (parsed.searchParams.has("dbName") || (name !== "devcraft_auth" && !isTestDatabase)) {
    throw new Error("Dedicated auth database required");
  }
  return name;
}
