# A workflow change, pushed from your machine

An env pushes with its own GitHub credential, which doesn't write workflows: an App's token
never gets the Workflows permission, and a token should lack it too
([why](../../SECURITY.md#github)). So GitHub refuses a push whose commits change
`.github/workflows/`. Such a branch goes out
through you: the env asks, you read what it changes, and umpio pushes it with your own git.

## In the env

Commit on a branch, on top of the remote's branch if it has one, then ask from the repository's
folder:

```sh
sandbox request --push ci-cache --reason "cache yarn in CI" --wait
```

Without a branch name it asks for the current one. An agent does this itself: its briefing
tells it how.

## On your machine

The request shows in `umpio requests`, in `umpio ui` and as a notification. Approving it brings
the commits here and shows them as read on this machine, not as the env tells it: every commit
and file, and the whole diff under `.github/`.

```console
$ umpio approve -e web 4
```

Read that diff as code the sandbox wrote: once pushed, CI runs it with CI's secrets. A yes
pushes exactly that commit to that branch, with your git, to the remote the env's config names:
never forced, without tags, never to a protected branch or the remote's default. `umpio ui`
shows the same review, with "Push from this machine".

A push from your machine needs:

- a remote on GitHub: the env's clone URL, or the `origin` of the folder it was copied from;
- your own git able to change workflows there: over SSH, or with a token that has the
  `workflow` scope.

## When it doesn't push

`umpio approve` says why, and the `umpio reject --note` that tells the env:

- the branch moved on in the env: the env asks again;
- the remote's branch has commits the env's lacks: the env rebases and asks again;
- a protected branch, or the remote's default: the env picks another.

A push that fails for any other reason stays pending, and `umpio approve` tries again.
