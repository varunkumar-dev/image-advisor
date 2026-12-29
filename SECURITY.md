# Security

## Report a problem

Please don't open a public issue for a security problem. [Report it privately on GitHub](https://github.com/varunkumar-dev/image-advisor/security/advisories/new) instead. Say which version you use, what happens and how to repeat it.

If that link doesn't work, open a normal issue that only asks for a private way to reach us, without any details.

This is a small project, so there is no promised response time.

Fixes go into the newest release. Older ones are not updated.

## What counts

These are examples of security problems in image-advisor:

- An image is shown as clean, or gets a better score, because data was missing, damaged or out of date.
- An image with a vulnerability that's being used in attacks is recommended without a warning, or named as the one to try next.
- Data from a public source or an image makes the program write or delete files outside its own cache folder, or run something. The one exception is `image-advisor update`, which replaces the program with the newest release.
- `image-advisor update` installs something other than the newest release from this repository, or runs without being asked to.
- Something about your project is sent to a public source.

A vulnerability in a Docker image itself should go to the people who publish that image. If the answer leaves out one that [OSV](https://osv.dev) lists for software in the image, a normal issue is fine. So is one about the [known limits](README.md#what-it-cant-do).
