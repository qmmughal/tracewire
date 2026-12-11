import Anthropic from "@anthropic-ai/sdk";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";

const anthropic = new Anthropic();

/** Ask Claude to classify a support ticket. */
export async function classify(ticket: string): Promise<string> {
  const msg = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 64,
    messages: [{ role: "user", content: `Classify this ticket: ${ticket}` }],
  });
  return msg.content[0].type === "text" ? msg.content[0].text : "";
}

export const mcp = new Client({ name: "contoso", version: "1.0.0" });
