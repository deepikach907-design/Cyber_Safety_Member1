# Cyber Safety Awareness site

## Run locally

Use a Node.js version that provides the built-in `node:sqlite` module, then start the server:

```powershell
npm start
```

Open `http://127.0.0.1:3000`. User registration and login are available at `/login.html`. Open `/admin-login.html` and create the first admin account there; once created, sign in with that account on the same page. First-admin setup closes after the first account is created.

User accounts, the admin account, quiz attempts, and feedback are saved in `quiz-results.db`. Passwords are stored as salted password hashes. Sessions expire after 12 hours or when the server restarts.

## Publish online with Render

This app needs a persistent disk for SQLite. Render's free web services do not include persistent disks, so choose a paid web service plan if you want submissions to remain saved across restarts and deployments.

1. Create a GitHub repository and publish this project folder. Keep the repository private. `.gitignore` excludes the local SQLite database files.
2. In Render, choose **New → Web Service**, connect GitHub, and select the repository.
3. Set **Build Command** to `npm install` and **Start Command** to `npm start`.
4. Add a persistent disk with mount path `/var/data`.
5. Add these environment variables in the Render service settings:
   - `DB_PATH` = `/var/data/quiz-results.db`
   - `PUBLIC_DEPLOYMENT` = `true`
   - `ADMIN_SETUP_KEY` = a long, private one-time setup key you choose
6. Deploy. Open the Render URL, go to **Admin Login**, and create the first admin. Enter the same setup key in the one-time setup field. After setup, the admin login uses the account email and password.

The hosted service starts with a new database. Data in the local `quiz-results.db` stays on your computer and is not pushed to GitHub.
