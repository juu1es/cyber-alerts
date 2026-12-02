# Cyber Alerts

Push notifications to your phone when something big breaks in security:

| Source | What triggers a push | Priority |
|---|---|---|
| **CISA KEV** | A new vulnerability confirmed as actively exploited | 🔴 Urgent |
| **News** (BleepingComputer, The Hacker News, The Record, SecurityWeek, Krebs, Dark Reading) | Headline says zero-day / actively exploited / emergency directive / supply chain attack | 🔴 Urgent |
| **News** | Big attack, breach, ransomware, critical flaw, especially at a vendor on your watch list | 🟠 High / normal |
| **CISA advisories** | Any new advisory | 🟠 High |
| **NVD** | New CVE scored 9.0+ affecting a vendor on your watch list | 🟠 High |

The same story from several outlets only pings you once. Weekly recaps, webinars, funding news and
sponsored posts are skipped. At most 8 pushes per check; anything beyond that arrives as one summary.

It runs free on GitHub Actions and sends through [ntfy](https://ntfy.sh), a free push app for iPhone
and Android.

## Fast checks (every 5 minutes)

GitHub's built-in schedule is unreliable for small repos: in practice it ran only every 5 to 10
hours. So a free outside timer, [cron-job.org](https://cron-job.org), starts the check every 5
minutes instead. The GitHub schedule stays on as a backup.

1. **Make a GitHub token that can only start this workflow.** GitHub → Settings → Developer settings
   → Personal access tokens → Fine-grained tokens → Generate new token. Name it `cyber-alerts
   trigger`, set an expiration (a year is fine), Repository access: *Only select repositories* →
   `cyber-alerts`. Permissions → Repository → **Actions: Read and write**. Nothing else. Copy the token.
2. **Create a free cron-job.org account**, then Create cronjob:
   - URL: `https://api.github.com/repos/juu1es/cyber-alerts/actions/workflows/alerts.yml/dispatches`
   - Schedule: every 5 minutes
   - Advanced → Request method: **POST**
   - Headers: `Authorization: Bearer <your token>`, `Accept: application/vnd.github+json`,
     `X-GitHub-Api-Version: 2022-11-28`
   - Request body: `{"ref":"main"}`
   - Save, then "Test run". A good response is **204**, and a new run appears under Actions.

If the token expires, the timer fails and checks fall back to GitHub's slow schedule; make a new token.

## Phone setup

1. Install **ntfy** from the App Store or Google Play.
2. Tap **+** (Subscribe to topic), type your topic name (the same one saved as the `NTFY_TOPIC`
   secret), leave the server as `ntfy.sh`, and subscribe.
3. iPhone: allow notifications when asked. To make urgent alerts loud, go to
   Settings → Notifications → ntfy and turn on sounds and banners.
4. Android: tap the topic → ⋮ → **Notification settings** to choose sounds per priority, and turn
   off battery optimization for ntfy (Settings → Apps → ntfy → Battery → Unrestricted).

Your topic name is the only thing protecting your feed; anyone who knows it can read or send to it.
Keep it long and random.

## Tuning

Edit `config.json` on GitHub (pencil icon) and commit:

- `vendors`: the products you care about. Raises priority for news and is required for NVD alerts.
- `high_value_targets`: government, military and critical infrastructure. A headline naming one is high priority.
- `big_news_keywords`: what makes a news story worth a push at all.
- `urgent_keywords`: words in a headline that make it urgent.
- `ignore_keywords`: headlines to never send.
- `nvd_min_score`, `max_alerts_per_run`, `rss_feeds`.

## Run it by hand

GitHub → **Actions** → **Cyber alerts** → **Run workflow**. Or locally:

```bash
DRY_RUN=1 python cyber_alerts.py          # print what would be sent
NTFY_TOPIC=your-topic python cyber_alerts.py
```

The first run only records what already exists and sends one "set up" message, so you aren't flooded.
`state.json` remembers what has been sent; the workflow commits it after each run.

Optional secrets: `NVD_API_KEY` (free from NVD, raises its rate limit), `NTFY_TOKEN` (if you use a
protected ntfy server; set `NTFY_SERVER` in the workflow too).
