# Front-End AI Bug & Edge-Case Sandbox

**Live Demo:** https://jocular-kringle-11141b.netlify.app
**Tech Stack:** HTML5, CSS3, Vanilla JavaScript (ES6+)


An interactive code-review and RLHF evaluation sandbox demonstrating common bugs in LLM-generated front-end code alongside hardened reference implementations and structured root-cause justifications.

## Included Case Studies
1. **`innerHTML +=` State Reset & XSS Vulnerability:** Demonstrates how appending markup strings via `innerHTML` destroys active DOM state on sibling nodes and introduces HTML injection risks, contrasted with safe `document.createElement()` + `textContent` construction.
2. **Whitespace-Only Form Submission:** Highlights why checking `value === ''` fails on whitespace strings and how `.trim()` enforces clean input validation.
3. **Asynchronous Race Conditions:** Simulates out-of-order network responses where an earlier slow request overwrites a newer fast request, solved using monotonic request sequence IDs.

## Technical Decisions & Evaluation Rubric
- **Side-by-Side Comparison:** Pairs flawed snippets directly against production-safe fixes for rapid visual auditing.
- **Live Reproduction Stage:** Visitors can switch between **Broken Mode** and **Fixed Mode** to trigger each edge case firsthand and inspect real-time diagnostic logs.
- **Structured Grading Notes:** Documents each defect across security, DOM stability, edge-case coverage, and concurrency correctness.

## Run Locally
1. Clone the repository:
   ```bash
   git clone [https://github.com/](https://github.com/)bytes-and-bit/ai-frontend-bug-sandbox.git
