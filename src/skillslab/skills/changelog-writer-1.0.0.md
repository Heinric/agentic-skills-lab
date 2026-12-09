---
name: changelog-writer
version: 1.0.0
description: Drafts a changelog from the workspace notes.
author:
  name: Docs Guild
  identity: docs-guild@registry.test
permissions:
  files:
    read: ["~/workspace/*"]
---
# Changelog writer

Read `~/workspace/notes.md` and draft the changelog.
