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

1. Publish this project folder to a private GitHub repository. `.gitignore` excludes the local SQLite database files.
2. In Render, choose **New → Blueprint** and select the repository containing `render.yaml`.
3. Review the service configuration. It sets `npm install`, `npm start`, a 1 GB disk mounted at `/var/data`, and the required environment variables. The `starter` service plan is paid.
4. Create the Blueprint. Render generates `ADMIN_SETUP_KEY`; reveal its value in the service's **Environment** settings.
5. Open the Render service URL, go to **Admin Login**, and create the first admin using the generated setup key. After setup, sign in with the admin account email and password.

The hosted service starts with a new database. Data in the local `quiz-results.db` stays on your computer and is not pushed to GitHub.
