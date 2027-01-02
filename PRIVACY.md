# Privacy

What `login.flisk.si` keeps about you, written from the code. What is the same on every Flisk site is on the [shared privacy page](https://flisk.si/privacy/).

## What is stored

When you sign in with GitHub, Flisk Login keeps one user for you in its database (Cloudflare Durable Objects, in the EU):

- a random Flisk user id, for example `usr_` and 32 characters
- your GitHub name and your GitHub account number
- when your user was made, and the day you last signed in
- for each browser where you signed in: when that was, and a code made from the secret in that browser's cookie. The code cannot open anything
- for each site that you opened with the new sign-in: which site, since when, when you last proved who you are, and a code made from the site's key for it. Only so can "Sign out of them in every browser" end it
- for a minute, while a site signs you in: the page you return to, and your GitHub name, number and the day your GitHub account was made
- if you asked us for more than 20 accounts in one browser: the number you may have
- if you are in a team: which one, your role in it, since when, and who added you
- if somebody invites you to a team: your GitHub name and number, the role, and who invited you. This can happen before you ever signed in. It ends after 14 days, when you accept or decline, or when the admin who invited you stops being one
- what you changed in a team, and what others changed about you in it, for 90 days

If you have an account without GitHub (not open to anybody yet), also:

- with Google: Google's number for you and your name there. We ask for no email address
- with a Flisk account: the name you chose, and for each passkey its id, its public key and the day you added it. Your finger, face or PIN never leaves your device. For recovery codes we keep a code made from each, which cannot be turned back. For five minutes, while your device answers, the question we asked it
- with agent accounts: their names, that they are yours, and for 90 days on which site you opened them and when

An account without GitHub is seen, copied and deleted on [login.flisk.si/manage](https://login.flisk.si/manage). One that never got a second way to sign in is deleted after a day. Against many tries we let Cloudflare count by IP address for a minute. We do not store the address.

It stores no email address, no GitHub token, no IP address and no name of your device. We need these rows to know that it is you when you come back.

**How long:** until you delete your data, or until you have not signed in for 24 months. We have no email address of yours, so we cannot warn you before that. What we keep for a browser ends 30 days after you signed in there, or when you take the account off the list. What we keep for a site ends 30 days after you opened it, or when you sign out of it or of every browser.

When you delete your data, your GitHub number and a used one-time code stay for an hour or until the next sign-in of anybody after that. They stop a mistake from deleting many people at once.

If you are the only person in a team, the team is deleted with you. If others are in it and you are its only admin, make somebody else an admin before you delete your data. A team without an admin could not remove anybody any more.

If we block an account, its GitHub number is also on our block list, until we end the block. It stays there when you delete your data, so that a deletion does not end a block.

## Get a copy, or delete it

On [account.flisk.si/your-data](https://account.flisk.si/your-data), or write to [hello@flisk.si](mailto:hello@flisk.si). Copies in Cloudflare's backups cannot be deleted one by one. They expire by themselves within 30 days.

## Cookies

- `__Host-login_state`: protects a sign-in while it is running, 600 seconds.
- `__Host-flisk_accounts`: one secret for each account that signed in here with this browser, 20 at most, 30 days. With it "Switch account" shows your accounts, and one press switches. On a computer that you share, take your accounts off the list: press "Switch account" on [Chat](https://chat.flisk.si), then "Sign out of all accounts in this list". Signing out of a site does not do this.

## Who else sees something

- When you pick an account from the list, we ask GitHub which name belongs to its number now. Your browser loads the pictures in the list from GitHub.
- GitHub signs you in. We ask it for no permission beyond who you are, and throw its token away at once.
- The other people in your team see your GitHub name, your role and since when you are in the team. Its admins also see open invitations and the last 100 changes of 90 days.
- Flisk services where a team can have things, such as [Analytics](https://analytics.flisk.si), ask us which teams you are in and with which role.
- When an admin invites somebody, we ask GitHub which number belongs to that name.
- Cloudflare runs this service and its database.
- The site you came from gets your GitHub name and number, in a signed note that is valid for 60 seconds and for that site only.
- Visits are counted without cookies by Flisk Analytics (`flisk.sh/a.js`), as the shared page says.

## Fonts

The typeface, Flisk Sans, loads from GitHub (raw.githubusercontent.com, with its stylesheet from flisk.si), so GitHub receives your IP address.

## Contact

[hello@flisk.si](mailto:hello@flisk.si)
