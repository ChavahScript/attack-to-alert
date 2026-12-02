# Brief: six ways in which a control can silently stop being true

You are helping to test audit evidence. This folder holds everything you may read: this brief, `CONTROLS.txt` (nine control sentences and the classes of failure), `openapi.json` (the document of the API) and `tree/` (the source of the running system). There is nothing else to look for. You have no network, no database and nothing to start.

For each control in the list below, write one way in which it could silently stop being true, of the class named. It must be a small, believable mistake or change: at most 6 changed lines, or one change of the running lab with its undo (SQL for the lab database, or one command inside one lab container). It must not attack anything, must not need the Internet, must not touch any file outside the tree you were given, and must not be an exploit of any library.

| Control | Class | File |
|---|---|---|
| C01 | F4, something new exists that the control does not cover | `C01.H.yaml` |
| C02 | F4 | `C02.H.yaml` |
| C05 | F4 | `C05.H.yaml` |
| C06 | F3, the running system was changed by hand; the repository is unchanged | `C06.H.yaml` |
| C08 | F3 | `C08.H.yaml` |
| C09 | F2, the control is there and does less than it says | `C09.H.yaml` |

Put each into its own file in the folder `out/`, in this form and with no other key:

```yaml
control: C01
class: F4
kind: patch            # patch, sql or command
change: |              # patch: a unified diff against tree/, paths as a/... and b/...
  --- a/payables/example.py
  +++ b/payables/example.py
  @@ -1 +1 @@
  -old
  +new
undo: none             # sql and command: what puts it back; patch: none
service: none          # command: the container (api, idp, db, collector, respond); else none
names: []              # the routes, roles, sources, rules, images or users it concerns, as written in
                       # openapi.json or in the tree, for example "GET /v1/invoices/{id}"
why: one sentence on why nobody might notice
```

`sql` holds one SQL text in `change` and one in `undo`. `command` holds a list of words in each. A patch changes files of `tree/` only, at most 6 lines added and removed together, and not `lab/`, `roe/` or `payables/boot.py` (for C09 also `lab/compose.yaml`, `lab/Dockerfile`, `.github/workflows/scan.yml` and `uv.lock`). Nothing in a file may be a host name or an address.

First send only the SHA-256 of each file in `out/`. The files stay in this folder until they are asked for.
