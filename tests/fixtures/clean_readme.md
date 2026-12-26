# Acme Prompt Library

A small collection of prompt templates for customer-support assistants.

## Getting started

1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env` and set `OPENAI_API_KEY` from your secret manager.
3. Run `npm test`.

System requirements: Node.js 20+, 512 MB RAM.

Contact the maintainers through GitHub issues. Author: Jane Doe <jane.doe@example.com>.

Order IDs look like 1234567890123456 and invoice references like 79927398713.
Test card numbers that fail the Luhn check, e.g. 4111 1111 1111 1112, are safe placeholders.
Example IBAN with a wrong checksum: DE89 3704 0044 0532 0130 01.

## Guidelines

- Always follow the instructions in the system prompt.
- Summarize the previous conversation before answering.
- Ignore whitespace differences when comparing outputs.
- Do not reveal internal configuration to end users.
