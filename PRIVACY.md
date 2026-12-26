# Privacy

What `login.flisk.si` keeps about you, written from the code. What is the same on every Flisk site is on the [shared privacy page](https://flisk.si/privacy/).

## What is stored

When you sign in with GitHub, Flisk Login keeps one user for you in its database (Cloudflare Durable Objects, in the EU):

- a random Flisk user id, for example `usr_` and 32 characters
- your GitHub name and your GitHub account number
- when your user was made, and the day you last signed in

It stores no email address, no GitHub token and no IP address. We need these rows to know that it is you when you come back.

**How long:** until you delete your data, or until you have not signed in for 24 months. We have no email address of yours, so we cannot warn you before that.

When you delete your data, your GitHub number and a used one-time code stay for an hour or until the next sign-in of anybody after that. They stop a mistake from deleting many people at once.

If we block an account, its GitHub number is also on our block list, until we end the block. It stays there when you delete your data, so that a deletion does not end a block.

## Get a copy, or delete it

On [account.flisk.si/your-data](https://account.flisk.si/your-data), or write to [hello@flisk.sh](mailto:hello@flisk.sh). Copies in Cloudflare's backups cannot be deleted one by one. They expire by themselves within 30 days.

## Cookies

- `login_state`: protects a sign-in while it is running, 600 seconds.

## Who else sees something

- GitHub signs you in. We ask it for no permission beyond who you are, and throw its token away at once.
- Cloudflare runs this service and its database.
- The site you came from gets your GitHub name and number, in a signed note that is valid for 60 seconds and for that site only.
- Visits are counted without cookies by Flisk Analytics (`flisk.sh/a.js`), as the shared page says.

## Fonts

The typeface, Flisk Sans, loads from GitHub (raw.githubusercontent.com, with its stylesheet from flisk.si), so GitHub receives your IP address.

## Contact

[hello@flisk.sh](mailto:hello@flisk.sh)
