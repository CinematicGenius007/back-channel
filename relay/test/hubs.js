// Test hub ids and secrets. Each test takes its own hub, so each gets a fresh object.
export const hubId = (n) => n.toString(16).padStart(16, '0');
export const secretOf = (n) => `test secret ${n} – not for deployment`;
export const HUB_COUNT = 64;

export function secretBindings() {
  const bindings = {};
  for (let n = 1; n <= HUB_COUNT; n++) bindings[`RELAY_SECRET_${hubId(n)}`] = secretOf(n);
  return bindings;
}
