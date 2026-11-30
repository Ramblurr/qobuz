import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { delimiter, join } from "node:path"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { createKeychainStore } from "../src/index.js"

// Stands in for libsecret's secret-tool: one file per attribute set, every
// invocation's argv appended to argv.log. Like the real tool it parses
// options anywhere before `--`, and a `locked` file in its directory makes it
// behave as a locked collection does.
const FAKE_SECRET_TOOL = `#!/bin/sh
dir=$(dirname "$0")
printf '%s\\n' "$*" >> "$dir/argv.log"
command=$1
shift
attributes=
while [ $# -gt 0 ]; do
  case $1 in
    --) shift; attributes="$attributes $*"; break ;;
    --label=*) ;;
    --help) echo "usage: secret-tool store --label='label' attribute value ..."; exit 0 ;;
    -*) echo "secret-tool: Unknown option $1" >&2; exit 1 ;;
    *) attributes="$attributes $1" ;;
  esac
  shift
done
item="$dir/item-$(printf '%s' "$attributes" | cksum | cut -d' ' -f1)"
[ -f "$dir/locked" ] && locked=1
case $command in
  store) cat > "$item" ;;
  lookup) [ -z "$locked" ] && [ -f "$item" ] || exit 1; cat "$item" ;;
  clear) [ -z "$locked" ] && [ -f "$item" ] || exit 1; rm "$item" ;;
  search)
    [ -f "$item" ] || exit 0
    echo "[/1]"
    if [ -n "$locked" ]; then
      echo "secret-tool: Cannot get secret of a locked object" >&2
    else
      echo "secret = $(cat "$item")"
    fi ;;
esac
`

const FAILING_SECRET_TOOL = `#!/bin/sh
echo "secret-tool: Could not connect: No such file or directory" >&2
exit 1
`

const SILENTLY_FAILING_SECRET_TOOL = `#!/bin/sh
exit 1
`

const EARLY_EXITING_SECRET_TOOL = `#!/bin/sh
exit 0
`

const credentials = { appId: "100000001", token: "SECRET-TOKEN" }

describe("createKeychainStore", () => {
  const platform = process.platform
  const path = process.env.PATH
  let bin: string

  const usePlatform = (value: NodeJS.Platform) =>
    Object.defineProperty(process, "platform", { value })

  const installSecretTool = async (script: string) => {
    await writeFile(join(bin, "secret-tool"), script)
    await chmod(join(bin, "secret-tool"), 0o755)
    process.env.PATH = [bin, path].join(delimiter)
  }

  const lockCollection = () => writeFile(join(bin, "locked"), "")
  const unlockCollection = () => rm(join(bin, "locked"))

  const invocations = async () =>
    (await readFile(join(bin, "argv.log"), "utf8")).trim().split("\n")

  beforeEach(async () => {
    bin = await mkdtemp(join(tmpdir(), "qobuz-secret-tool-"))
    usePlatform("linux")
  })

  afterEach(async () => {
    usePlatform(platform)
    process.env.PATH = path
    await rm(bin, { recursive: true, force: true })
  })

  it("saves, loads and clears credentials through secret-tool", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)
    const store = createKeychainStore({ service: "qobuz-test", account: "me" })

    await store.save({ ...credentials, savedAt: "2026-01-01T00:00:00.000Z" })
    expect(await store.load()).toEqual({
      ...credentials,
      savedAt: "2026-01-01T00:00:00.000Z",
    })

    await store.clear()
    expect(await store.load()).toBeUndefined()
  })

  it("keys the secret by service and account, never passing it in argv", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)

    await createKeychainStore().save(credentials)

    const [store] = await invocations()
    expect(store).toMatch(/^store .* service qobuz account credentials$/)
    expect(store).not.toContain(credentials.token)
  })

  it("treats option-like service and account values as attributes", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)
    const store = createKeychainStore({ service: "--label=x", account: "--help" })

    await store.save(credentials)
    expect(await store.load()).toMatchObject(credentials)

    await store.clear()
    expect(await store.load()).toBeUndefined()
  })

  it("loads undefined when nothing is stored", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)

    expect(await createKeychainStore().load()).toBeUndefined()
  })

  it("clears without error when nothing is stored", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)

    await expect(createKeychainStore().clear()).resolves.toBeUndefined()
  })

  it("reports a locked entry instead of reading as logged out", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)
    const store = createKeychainStore()
    await store.save(credentials)
    await lockCollection()

    await expect(store.load()).rejects.toThrow(/is locked\. Unlock/)
  })

  it("fails to clear a locked entry and leaves it stored", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)
    const store = createKeychainStore()
    await store.save(credentials)
    await lockCollection()

    await expect(store.clear()).rejects.toThrow(/is locked\. Unlock/)
    await unlockCollection()
    expect(await store.load()).toMatchObject(credentials)
  })

  it("fails to save when secret-tool exits 1 without a message", async () => {
    await installSecretTool(SILENTLY_FAILING_SECRET_TOOL)

    await expect(createKeychainStore().save(credentials)).rejects.toThrow(
      /Secret Service/,
    )
  })

  it("fails to save when secret-tool exits before reading the secret", async () => {
    await installSecretTool(EARLY_EXITING_SECRET_TOOL)
    const token = "x".repeat(1024 * 1024)

    await expect(
      createKeychainStore().save({ ...credentials, token }),
    ).rejects.toThrow(/EPIPE/)
  })

  it("explains how to fix a missing secret-tool", async () => {
    const store = createKeychainStore()
    process.env.PATH = bin

    await expect(store.load()).rejects.toThrow(
      /secret-tool not found.*libsecret/,
    )
    await expect(store.save(credentials)).rejects.toThrow(/libsecret/)
  })

  it("surfaces Secret Service errors instead of treating them as logged out", async () => {
    await installSecretTool(FAILING_SECRET_TOOL)
    const store = createKeychainStore()

    await expect(store.load()).rejects.toThrow(
      /Could not connect.*Secret Service such as GNOME Keyring or KWallet/,
    )
    await expect(store.save(credentials)).rejects.toThrow(/Could not connect/)
    await expect(store.clear()).rejects.toThrow(/Could not connect/)
  })

  it("keeps the macOS behaviour on platforms without a Secret Service", async () => {
    usePlatform("win32")
    process.env.PATH = bin
    const store = createKeychainStore()

    expect(await store.load()).toBeUndefined()
    await expect(store.clear()).resolves.toBeUndefined()
    await expect(store.save(credentials)).rejects.toThrow(/ENOENT/)
  })
})
