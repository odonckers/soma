import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmdirSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { connect, readShell, waitForTurn } from "../src/botd.ts";
import { BotdError, FrameReader, encodeFrame } from "../src/protocol/connection.ts";
import { uuidv7 } from "../src/protocol/ids.ts";
import { defaultSocketPath } from "../src/protocol/socket.ts";

test("frames split across chunks and packed together both decode", () => {
  const a = encodeFrame({ type: "heartbeat" });
  const b = encodeFrame({ type: "hello", protocol: 1, client: "test" });
  const bytes = Buffer.concat([a, b]);
  const reader = new FrameReader();
  assert.deepEqual(reader.push(bytes.subarray(0, 3)), []);
  assert.deepEqual(reader.push(bytes.subarray(3, a.length + 2)), [{ type: "heartbeat" }]);
  assert.deepEqual(reader.push(bytes.subarray(a.length + 2)), [{ type: "hello", protocol: 1, client: "test" }]);
});

test("a frame is a 4-byte big-endian length, then the JSON", () => {
  const frame = encodeFrame({ type: "heartbeat" });
  assert.equal(frame.readUInt32BE(0), 20);
  assert.equal(frame.subarray(4).toString(), '{"type":"heartbeat"}');
});

test("a frame over 16 MiB is refused", () => {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(16 * 1024 * 1024 + 1, 0);
  assert.throws(() => new FrameReader().push(head), /frame of/);
});

test("the socket path follows botd's XDG rule", () => {
  assert.equal(defaultSocketPath({ XDG_RUNTIME_DIR: "/run/user/501" }, "/Users/o"), "/run/user/501/botd/server.sock");
  assert.equal(defaultSocketPath({ XDG_STATE_HOME: "/s" }, "/Users/o"), "/s/botd/run/server.sock");
  assert.equal(defaultSocketPath({}, "/Users/o"), "/Users/o/.local/state/botd/run/server.sock");
});

test("ids are version 7 UUIDs that sort by time", () => {
  const a = uuidv7(1_700_000_000_000);
  const b = uuidv7(1_700_000_000_001);
  assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.ok(a < b);
});

test("readShell and waitForTurn reject promptly when the server closes after subscribe ack", async () => {
  const dir = mkdtempSync(join(tmpdir(), "raybot-disconnect-"));
  const socketPath = join(dir, "fixture.sock");
  const server = createServer((socket) => {
    const reader = new FrameReader();
    socket.on("data", (chunk: Buffer) => {
      for (const frame of reader.push(chunk) as Array<{ type?: string; id?: number; body?: { method?: string } }>) {
        if (frame.type === "hello") {
          socket.write(
            encodeFrame({
              type: "hello",
              protocol: 1,
              role: "operator",
              heartbeat_ms: 1000,
              server: "fixture",
              log_id: "00000000-0000-4000-8000-000000000000",
            } as never),
          );
        } else if (frame.body?.method === "subscribe") {
          socket.end(
            encodeFrame({
              type: "response",
              id: frame.id,
              body: { kind: "subscribed", resumed: false },
            } as never),
          );
        }
      }
    });
  });
  server.listen(socketPath);
  await once(server, "listening");
  try {
    const shellConn = await connect(socketPath);
    await assert.rejects(
      () => readShell(shellConn),
      (error: unknown) => error instanceof BotdError && error.code === "closed",
    );

    const turnConn = await connect(socketPath);
    await assert.rejects(
      () => waitForTurn(turnConn, "thread", "turn", 10_000),
      (error: unknown) => error instanceof BotdError && error.code === "closed",
    );
  } finally {
    server.close();
    await once(server, "close");
    rmdirSync(dir);
  }
});

test("readShell rejects without unhandledRejection when the server closes before subscribe ack", async () => {
  const dir = mkdtempSync(join(tmpdir(), "raybot-preack-"));
  const socketPath = join(dir, "fixture.sock");
  const server = createServer((socket) => {
    const reader = new FrameReader();
    socket.on("data", (chunk: Buffer) => {
      for (const frame of reader.push(chunk) as Array<{ type?: string; body?: { method?: string } }>) {
        if (frame.type === "hello") {
          socket.write(
            encodeFrame({
              type: "hello",
              protocol: 1,
              role: "operator",
              heartbeat_ms: 1000,
              server: "fixture",
              log_id: "00000000-0000-4000-8000-000000000000",
            } as never),
          );
        } else if (frame.body?.method === "subscribe") {
          socket.end();
        }
      }
    });
  });
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  server.listen(socketPath);
  await once(server, "listening");
  try {
    const conn = await connect(socketPath);
    await assert.rejects(
      () => readShell(conn),
      (error: unknown) => error instanceof BotdError && error.code === "closed",
    );
    await conn.closed;
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.deepEqual(unhandled, []);
  } finally {
    process.off("unhandledRejection", onUnhandled);
    server.close();
    await once(server, "close");
    rmdirSync(dir);
  }
});
