# crumble-action

Somebody sends you a pull request with a model file in it. Is it safe to load?

This checks the files in a pull request for dangerous pickles and other serialised
data, then leaves one comment saying what it found. **It never loads or runs them.**

It uses [crumble](https://github.com/b1scu1td3stroy3r/crumble) to read the files.
It's early days, so please [tell me](https://github.com/b1scu1td3stroy3r/crumble-action/issues) if it gets something wrong.

## Use it

Add `.github/workflows/crumble.yml` to your repo:

```yaml
name: crumble
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: b1scu1td3stroy3r/crumble-action@v1
```

You don't need to check out the code first. It reads the files through GitHub's API.
`v1` gets fixes as they come out. To stop it changing under you, swap it for a full commit ID.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `fail-on` | `critical` | Fails the check at this severity or above. Use `low`, `medium`, `high`, `critical` or `never`. |
| `comment` | `true` | Set to `false` to only write to the job summary. |

It also gives you a `severity` output, if you want to use the result in another step.

## What it checks

- Python pickle, including inside PyTorch files, other zips and NumPy arrays
- Java, .NET BinaryFormatter and Ruby Marshal
- PHP and ViewState, in files with a name like `.ser`, `.dat` or `.viewstate`
- Any of those compressed with gzip, bz2, xz or zlib

**High** doesn't always mean an attack. Ordinary machine learning models use the same
instructions. **Critical** means the file names something dangerous, like a shell command.

## What it misses

- Anything stored in Git LFS, or bigger than 20 MB. It tells you when it skips one.
- Anything past the first 4 MB of a compressed pickle, or the first 200 MB or 5,000 files
  of a zip. It tells you about those too.
- Other archives, such as `.tar` and `.7z`.
- Serialised text pasted inside source code.
- Older text-style pickles, unless the file is named like a pickle.
- A clever enough attack. A clean result means it found nothing, not that the file is safe.

## Pull requests from forks

GitHub doesn't let those leave comments, so the result goes in the job summary instead,
and the check still fails if it should. Please don't switch to `pull_request_target` to
get round it, because that gives strangers' pull requests more access than they need.

## Tests

```bash
python -m unittest discover -s tests
```

Needs Python 3.10+ and nothing else.

Written with AI assistance (Claude). MIT licence.
