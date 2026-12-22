# Threat model

## Assumed

- **The model is compromised.** It will follow any instruction in anything it reads, and it will be clever about it.
- Anyone can put text in the inbox and on web pages.
- An upstream server may change its tools after they were reviewed.

## Trusted

- The machine the gateway runs on, its policy file, and the person who approves calls.
- Systems of record (here, the CRM) to hold correct addresses and card numbers.

## What stops what

| Threat | Control |
|---|---|
| Instructions hidden in outside content | Flow rule: outside content + customer data = nothing goes out |
| Data disguised (base64, split up, in a subject or URL) | The rule looks at where data goes, not what it looks like. The model only holds tokens anyway |
| One customer asking for another's data | Tokens remember their record and only open for that record |
| Look-alike or combined addresses | One plain ASCII address or https URL, exact pattern match, anything else refused |
| Extra arguments such as `bcc` | External tools accept only the listed arguments |
| Tool changed after review | SHA-256 pin over the whole definition |
| New fields in a record | `other_fields: seal` |
| Slow copying, split refunds | Limits counted per session |
| Log edited later | HMAC chain plus a head file |
| A bug in the gateway | Any error refuses the call |

## Known gaps

1. **Anything that goes around the gateway.** If the agent also has a shell or its own network access, none of this applies.
2. **Fields marked `clear`.** The model sees them, so they can reach a customer the agent is allowed to write to.
3. **Free text inside trusted records.** Sealed as a whole when `other_fields: seal` is on. With `scan`, only known patterns are caught, so names and addresses are not.
4. **Internal destinations are trusted.** A company mailing list that forwards outside would be a hole.
5. **Trusted websites are not checked for redirects.** The gateway checks the address, not where the page sends you next.
6. **HTTP memory expires.** Over HTTP an agent's history clears after `session_idle_s`. Keep it longer than your longest conversation.
7. **The audit key sits on the same machine.** Someone who controls the host can rewrite history. Send logs somewhere else in production.
8. **Pictures and files are withheld, not inspected.** Safe, but some workflows will not work.
9. **Only MCP tools are covered.** Resources and prompts are not passed through at all.
