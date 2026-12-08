# INDRAPROJECTS backend

GitHub Pages hosts only the website (`index.html`). This API must be hosted separately (Render, Railway, Fly.io, etc.).

## What the server enforces
- Passwords stored as bcrypt hashes; login is rate limited; tokens expire after 8 hours.
- Every request re-checks the user's role and active status in the database.
- Admin: everything. Team Lead: only their own projects, interns and tasks. Intern: only their own tasks.
- The browser never receives other users' data or any password hash.

## Run locally
1. Install Node.js 18+.
2. `cd backend && npm install`
3. Set the variables in `.env.example` in your shell, then `npm start`.
   Example (Mac/Linux): `JWT_SECRET=... ADMIN_EMAIL=... ADMIN_PASSWORD=... ALLOWED_ORIGIN=http://localhost:5500 npm start`
4. Open `index.html` through a local server (e.g. VS Code Live Server) after setting `API_URL` to `http://localhost:3000`.

## Deploy on Render
1. Push this repo to GitHub (the `backend` folder included).
2. Render > New > Web Service > pick the repo, Root Directory `backend`, Build `npm install`, Start `npm start`.
3. Add the environment variables from `.env.example`. `ALLOWED_ORIGIN` = `https://jayavinaya9-eng.github.io`.
4. Attach a persistent disk and set `DB_PATH=/var/data/indra.db`. Without a disk, the free plan loses data on restart.
5. Open `https://YOUR-SERVICE.onrender.com/health`. It should show `{"ok":true}`.
6. In `index.html` set `const API_URL="https://YOUR-SERVICE.onrender.com";`, commit and push. GitHub Pages updates in about a minute.

First run creates the admin from `ADMIN_EMAIL` / `ADMIN_PASSWORD`. Log in as Admin, then add Team Leaders and Interns.
