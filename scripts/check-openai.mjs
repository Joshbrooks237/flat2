import "dotenv/config";
import OpenAI from "openai";

const k = process.env.OPENAI_API_KEY?.trim();
const model = process.env.FC_OPENAI_MODEL ?? "gpt-4o-mini";

if (!k) {
  console.log("OPENAI_API_KEY missing or whitespace-only — HOSTILE tier uses static JSON only.");
  process.exit(0);
}

console.log("OPENAI_API_KEY loaded.");

const client = new OpenAI({ apiKey: k, timeout: 15_000, maxRetries: 0 });

try {
  const completion = await client.chat.completions.create({
    model,
    messages: [
      {
        role: "user",
        content: 'Reply with ONLY valid JSON on one line: {"ping":true}',
      },
    ],
    temperature: 0,
    max_tokens: 80,
  });
  let text = completion.choices[0]?.message?.content?.trim() ?? "";
  console.log("Raw snippet:", text.slice(0, 200));
  if (text.startsWith("```")) {
    text = text.replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/s, "").trim();
  }
  JSON.parse(text);
  console.log("RESULT: OpenAI API is working for chat.completions (same path as honeypot).");
} catch (err) {
  console.error(
    "RESULT: OpenAI call failed:",
    err instanceof Error ? err.message : err,
  );
  console.error("HOSTILE tier will serve HONEYPOT_RENDER_FAILURE envelopes until fixed.");
  process.exit(1);
}
