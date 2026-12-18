# Security policy

Report a vulnerability in jsift privately through GitHub: open the
[Security tab](https://github.com/theLabXHQ/jsift/security) of this
repository and choose **Report a vulnerability**. Please do not open a
public issue for it.

Never paste a live credential into an issue, a pull request or a report.
If a finding or a missed secret needs an example, replace the value with a
fake of the same shape.

Things worth reporting include a way to make `--verify` send a secret
anywhere other than the provider's own host, a way for a scanned file to
make jsift write outside its output path, and anything that lets a page
reach the `--ui` server from another origin.
