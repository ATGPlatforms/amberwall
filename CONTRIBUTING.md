# Contributing to Amberwall

Thank you for helping. A few rules keep the project shippable.

## Issues first, for anything big

Open an issue before a large change, so nobody's work is wasted. Small fixes and typos can
go straight to a pull request.

## Every commit is signed off

Contributions come in under the project's licence, AGPL-3.0-or-later. Sign off each of your
commits with the Developer Certificate of Origin:

~~~
git commit -s
~~~

That adds a `Signed-off-by:` line with your name and email, certifying that you wrote the
change or have the right to pass it on. Pull requests are checked for it.

## AI-assisted contributions

Contributions made with AI assistance are welcome — disclosed, and understood by the person
who sends them. You answer for every line of your pull request.

## Before you open a pull request

~~~
make test
make lint
~~~

Both must pass. If your change moves a golden file (the rendered RouterOS scripts under
`internal/render/testdata/golden/`), regenerate with
`go test ./internal/render -update` and review the diff in your pull request — the reviewer
will. If you change the take-over wizard, run `make screenshots` and commit the images.

## Testing against a router

Never test on a router a household relies on. The integration tests run against a RouterOS
CHR under QEMU; the bench tests need `AW_BENCH_HOST` and `AW_BENCH_PASSWORD` and skip
without them. A take-over factory-resets the router: assume everything on it is lost.

## Commit style

One change per commit, with a
[conventional commit](https://www.conventionalcommits.org/) message: `feat:`, `fix:`,
`docs:`, `ci:`, and so on.

## Conduct

Be kind. Assume good faith, keep criticism about the code and not the person, and remember
that everyone here is volunteering their time.
