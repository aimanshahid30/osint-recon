# OSINT Recon

Passive domain intelligence platform built with Next.js and Tailwind. It runs entirely on Vercel: the scanners are serverless API routes, so no separate backend is needed.

## Features
- Seven parallel modules: DNS, RDAP registration, TLS certificate, subdomain discovery (certificate logs and common names), headers and technologies, email security (SPF, DKIM selectors, DMARC) and IP geolocation
- Security score from 0 to 100 with a fix recommendation for every finding
- Live scan log and an interactive, draggable attack surface graph
- JSON export, print view and local scan history

## Run locally
    npm install
    npm run dev
Open http://localhost:3000

## Deploy to Vercel
1. Push this folder to a GitHub repository.
2. In Vercel choose Add New, then Project, and import the repository.
3. Keep the defaults (framework: Next.js) and press Deploy. No environment variables are required.

Alternatively, run `npx vercel --prod` inside this folder.

## Notes
- The scan function is limited to 30 seconds (see vercel.json). Certificate log lookups on crt.sh can be slow, in which case the module falls back to common-name discovery.
- Requests to private and internal addresses are blocked, and a basic per-instance rate limit is applied. For a public deployment, add a durable rate limiter such as Upstash.
- Use only on domains you own or have written permission to assess.
