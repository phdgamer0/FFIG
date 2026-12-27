# ffigui

A Tauri window around `ffig`. It builds the command line from a form, starts the engine, and draws the hits as a tree while the scan runs. All the scanning happens in the engine; nothing here speaks HTTP.

## Running it

Build the engine first (`make` in the repository root), then:

```sh
cd frontend
npm install
npm run tauri dev                    # development, with hot reload
npm run tauri build -- --no-bundle   # release binary in src-tauri/target/release/ffigui
```

`make package` in the repository root builds packages that contain the engine as well.

The app looks for `ffig` in this order: the `FFIG_CORE` environment variable, the directory of its own executable, a `build/` directory in any parent of that directory (which is where `make` puts it in a checkout), and finally `PATH`.

You need the usual Tauri prerequisites: Rust, Node, and on Linux `webkit2gtk-4.1`.

## How it fits together

| File | Job |
|---|---|
| `src-tauri/src/lib.rs` | Starts and stops `ffig`, forwards its output to the window in chunks |
| `src/store.ts` | Holds the result tree and scan statistics, outside React |
| `src/TreeView.tsx` | Draws the rows of the tree that are on screen |
| `src/App.tsx` | The form, menus, status bar and details pane |
| `src/exporters.ts` | JSON, CSV, text, XML, HTML, ZIP, PNG, JPEG and PDF export |
| `src/theme.tsx` | Colour themes |
| `tests/store.test.ts` | Tests for the result tree, run with `npm test` (needs Node 24) |

The engine is run with `-l`, which makes it print one JSON object per line:

```json
{"t":"hit","path":"/admin","status":301,"size":162}
{"t":"prog","done":1200,"total":20000,"hits":3,"dropped":0}
{"t":"log","msg":"..."}
{"t":"crash","msg":"The target went down: /x (crashes/crash-001.py)"}
{"t":"done","done":20000,"total":20000,"hits":3,"dropped":0}
```

Stop sends the engine a SIGTERM, which makes it write out what it still holds and exit. Pressing Stop again kills it. Progress lines arrive ten times a second. `dropped` counts requests that were given up on after four failed attempts.

## Why the tree is built the way it is

The first version asked the engine for the whole tree as JSON after every hit and handed it to React, which created page elements for every node. Memory and time both grew with the square of the number of results: 20,000 hits in live mode used over 8 GB and did not finish. Even a single final tree of 200,000 nodes cost 5.8 GB, about 27 KB of page elements per row.

Now each hit is one line, added to a plain tree in `store.ts`. The view is told about changes at most a few times a second, walks only the open folders, and creates elements only for the rows inside the scroll window, which is around fifty no matter how large the scan is. 200,000 hits take about 57 MB of JavaScript memory.

`benchmarks/app_memory.py` measures the whole app, including the webview. It refuses to let the app grow past a limit and kills it if it does.
