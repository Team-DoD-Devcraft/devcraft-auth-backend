import { ConnectionString } from "mongodb-connection-string-url";

export function authDatabaseName(uri: string, environment: string | undefined) {
  let parsed: ConnectionString;
  try {
    parsed = new ConnectionString(uri);
  } catch {
    throw new Error("Invalid MongoDB connection string.");
  }

  const name = parsed.pathname.slice(1);
  if (environment === "local-smtp") {
    if (!/^mongodb:\/\/127\.0\.0\.1:\d+\/devcraft_auth_smtp_local\?directConnection=true$/.test(uri)) {
      throw new Error("The local SMTP profile requires a direct loopback connection to devcraft_auth_smtp_local.");
    }
    return name;
  }
  const isTestDatabase =
    environment === "test" && /^devcraft_auth_test\w*$/.test(name);
  if (parsed.searchParams.has("dbName") || (name !== "devcraft_auth" && !isTestDatabase)) {
    throw new Error("Dedicated auth database required");
  }
  return name;
}
