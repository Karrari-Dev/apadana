import { API_KEY_HEADER, API_KEY_PLACEHOLDER } from "@/lib/api-docs/endpoints";

export type ExampleLang = "curl" | "python" | "javascript" | "php";

export function panelOrigin(): string {
  if (typeof window === "undefined") return "https://your-panel.com";
  return window.location.origin;
}

export function quickstartCurl(origin: string): string {
  return `curl -H "${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}" ${origin}/api/v1/users`;
}

export function exampleCreateUser(lang: ExampleLang, origin: string): string {
  const url = `${origin}/api/v1/users`;
  if (lang === "curl") {
    return [
      `curl -X POST ${url} \\`,
      `  -H "${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}" \\`,
      `  -H "Idempotency-Key: $(uuidgen | tr '[:upper:]' '[:lower:]')" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{"username":"test_user","node_ids":[1],"openvpn_enabled":true,"expiry_type":"duration_days","expiry_days":30}'`,
    ].join("\n");
  }
  if (lang === "python") {
    return `from uuid import uuid4
import requests

resp = requests.post(
    "${url}",
    headers={"${API_KEY_HEADER}": "${API_KEY_PLACEHOLDER}", "Idempotency-Key": str(uuid4())},
    json={
        "username": "test_user",
        "node_ids": [1],
        "openvpn_enabled": True,
        "expiry_type": "duration_days",
        "expiry_days": 30,
    },
)
print(resp.status_code, resp.json())`;
  }
  if (lang === "javascript") {
    return `const resp = await fetch("${url}", {
  method: "POST",
  headers: {
    "${API_KEY_HEADER}": "${API_KEY_PLACEHOLDER}",
    "Idempotency-Key": crypto.randomUUID(),
    "Content-Type": "application/json"
  },
  body: JSON.stringify({
    username: "test_user",
    node_ids: [1],
    openvpn_enabled: true,
    expiry_type: "duration_days",
    expiry_days: 30
  })
});
const data = await resp.json();`;
  }
  return `<?php
$bytes = random_bytes(16);
$bytes[6] = chr((ord($bytes[6]) & 15) | 64);
$bytes[8] = chr((ord($bytes[8]) & 63) | 128);
$operation = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
$ch = curl_init("${url}");
curl_setopt_array($ch, [
  CURLOPT_POST => true,
  CURLOPT_HTTPHEADER => [
    "${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}",
    "Idempotency-Key: $operation",
    "Content-Type: application/json",
  ],
  CURLOPT_POSTFIELDS => json_encode([
    "username" => "test_user",
    "node_ids" => [1],
    "openvpn_enabled" => true,
    "expiry_type" => "duration_days",
    "expiry_days" => 30,
  ]),
  CURLOPT_RETURNTRANSFER => true,
]);
echo curl_exec($ch);`;
}

export function exampleListUsers(lang: ExampleLang, origin: string): string {
  const url = `${origin}/api/v1/users`;
  if (lang === "curl") {
    return `curl -H "${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}" ${url}`;
  }
  if (lang === "python") {
    return `import requests

resp = requests.get(
    "${url}",
    headers={"${API_KEY_HEADER}": "${API_KEY_PLACEHOLDER}"},
)
print(resp.json())`;
  }
  if (lang === "javascript") {
    return `const resp = await fetch("${url}", {
  headers: { "${API_KEY_HEADER}": "${API_KEY_PLACEHOLDER}" }
});
const data = await resp.json();`;
  }
  return `<?php
$ch = curl_init("${url}");
curl_setopt_array($ch, [
  CURLOPT_HTTPHEADER => ["${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}"],
  CURLOPT_RETURNTRANSFER => true,
]);
echo curl_exec($ch);`;
}

export function exampleDeleteUser(lang: ExampleLang, origin: string): string {
  const url = `${origin}/api/v1/users/1`;
  if (lang === "curl") {
    return `ETAG=$(curl -fsS -D - -o /dev/null -H "${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}" ${url} | tr -d '\\r' | sed -n 's/^ETag: //Ip')
test -n "$ETAG" && curl -fsS -X DELETE -H "${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}" -H "If-Match: $ETAG" -H "Idempotency-Key: $(uuidgen | tr '[:upper:]' '[:lower:]')" ${url}`;
  }
  if (lang === "python") {
    return `from uuid import uuid4
import requests

headers = {"${API_KEY_HEADER}": "${API_KEY_PLACEHOLDER}"}
current = requests.get("${url}", headers=headers)
current.raise_for_status()
headers.update({"Idempotency-Key": str(uuid4()), "If-Match": current.headers["ETag"]})
resp = requests.delete("${url}", headers=headers)
print(resp.status_code, resp.json())`;
  }
  if (lang === "javascript") {
    return `const url = "${url}";
const headers = { "${API_KEY_HEADER}": "${API_KEY_PLACEHOLDER}" };
const current = await fetch(url, { headers });
const revision = current.headers.get("ETag");
if (!current.ok || !revision) throw new Error("Cannot read user revision");
const resp = await fetch(url, {
  method: "DELETE",
  headers: { ...headers, "If-Match": revision, "Idempotency-Key": crypto.randomUUID() }
});
console.log(resp.status, await resp.json());`;
  }
  return `<?php
$bytes = random_bytes(16);
$bytes[6] = chr((ord($bytes[6]) & 15) | 64);
$bytes[8] = chr((ord($bytes[8]) & 63) | 128);
$operation = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
$ch = curl_init("${url}");
$headers = ["${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}"];
$revision = null;
curl_setopt_array($ch, [
  CURLOPT_HTTPHEADER => $headers,
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$revision) {
    if (strncasecmp($line, "ETag:", 5) === 0) $revision = trim(substr($line, 5));
    return strlen($line);
  },
]);
if (curl_exec($ch) === false || curl_getinfo($ch, CURLINFO_HTTP_CODE) !== 200 || !$revision) {
  throw new RuntimeException("Cannot read user revision");
}
curl_setopt_array($ch, [
  CURLOPT_CUSTOMREQUEST => "DELETE",
  CURLOPT_HTTPHEADER => [...$headers, "If-Match: $revision", "Idempotency-Key: $operation"],
]);
echo curl_exec($ch);`;
}
