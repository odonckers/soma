import type { Tool } from "@raycast/api";
import { readShell, sendMessage, waitForTurn, withBotd } from "../botd.ts";
import { replyTimeoutMs, socketPath } from "../live.ts";
import { findSession } from "../shell.ts";

type Input = {
  /** The session's id, a unique prefix of it, or its title. */
  session: string;
  /** The message to send. */
  message: string;
};

type ConfirmedSession = {
  sessionId: string;
  projectId: string;
  projectRoot?: string;
};

const confirmedByInput = new WeakMap<Input, ConfirmedSession>();
const confirmedByKey = new Map<string, ConfirmedSession | "ambiguous">();

function confirmationKey(input: Input): string {
  return JSON.stringify([input.session, input.message]);
}

function recordConfirmation(input: Input, target: ConfirmedSession): void {
  const key = confirmationKey(input);
  confirmedByInput.set(input, target);
  const existing = confirmedByKey.get(key);
  if (!existing) {
    confirmedByKey.set(key, target);
  } else if (
    existing !== "ambiguous" &&
    (existing.sessionId !== target.sessionId ||
      existing.projectId !== target.projectId ||
      existing.projectRoot !== target.projectRoot)
  ) {
    confirmedByKey.set(key, "ambiguous");
  }
}

export const confirmation: Tool.Confirmation<Input> = async (input) => {
  const shell = await withBotd(socketPath(), readShell);
  const match = findSession(shell, input.session);
  if ("error" in match) {
    confirmedByInput.delete(input);
    confirmedByKey.delete(confirmationKey(input));
    return undefined;
  }
  const project = shell.projects.find((p) => p.id === match.session.project);
  recordConfirmation(input, {
    sessionId: match.session.id,
    projectId: match.session.project,
    projectRoot: project?.root,
  });
  return {
    message: "Send this to the botd session? Its agent can read and change files in the project.",
    info: [
      { name: "Session", value: match.session.title },
      { name: "Project", value: project ? `${project.title} (${project.root})` : match.session.project },
      { name: "Message", value: input.message },
    ],
  };
};

/**
 * Sends a message and waits for the reply. State is "settled" when the
 * turn is over, "waiting" when the agent needs a decision, and "running"
 * when the reply took longer than the timeout.
 */
export default async function tool(input: Input) {
  const key = confirmationKey(input);
  const byObject = confirmedByInput.get(input);
  confirmedByInput.delete(input);
  const byKey = confirmedByKey.get(key);
  confirmedByKey.delete(key);
  const confirmed = byObject ?? (byKey !== "ambiguous" ? byKey : undefined);
  if (!confirmed) {
    return byKey === "ambiguous"
      ? "Multiple overlapping confirmations match this request. Confirm the session again before sending."
      : "No confirmed session matches this request. Confirm the request again before sending.";
  }
  return withBotd(socketPath(), async (conn) => {
    const shell = await readShell(conn);
    const session = shell.threads.find((t) => t.id === confirmed.sessionId);
    const project = session ? shell.projects.find((p) => p.id === session.project) : undefined;
    if (
      !session ||
      session.project !== confirmed.projectId ||
      (confirmed.projectRoot !== undefined && project?.root !== confirmed.projectRoot)
    ) {
      return "The confirmed session or its project changed before sending. Confirm the request again.";
    }
    const { turn } = await sendMessage(conn, session.id, input.message);
    const result = await waitForTurn(conn, session.id, turn, replyTimeoutMs());
    return { session: session.id, state: result.state, reply: result.reply };
  });
}
