import { expect, it, vi } from "vitest";
import { runWireGuardPeerActions } from "./go-users-page";

it("keeps an accepted destination invalidated when subsequent destinations fail", async () => {
  const events: string[] = [];
  const nodes = [1, 2, 3];
  const submit = vi.fn(async (id: number) => {
    events.push(`submit:${id}`);
    if (id === 2) throw new Error("node unavailable");
  });
  const result = await runWireGuardPeerActions(nodes, submit, (id) => events.push(`accepted:${id}`));
  expect(result.accepted).toEqual([1, 3]);
  expect(result.failed).toEqual([{ nodeID: 2, error: new Error("node unavailable") }]);
  expect(events).toEqual(["submit:1", "accepted:1", "submit:2", "submit:3", "accepted:3"]);
});

it("does not invalidate on total failure", async () => {
  const callback = vi.fn();
  const result = await runWireGuardPeerActions([4], async () => { throw new Error("no reply"); }, callback);
  expect(result.accepted).toEqual([]);
  expect(result.failed).toHaveLength(1);
  expect(callback).not.toHaveBeenCalled();
});
