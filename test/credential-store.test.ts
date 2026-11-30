import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { delimiter, join } from "node:path"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { createKeychainStore } from "../src/index.js"

// Stands in for libsecret's secret-tool: one file per attribute set, every
// invocation's argv appended to argv.log.
const FAKE_SECRET_TOOL = `#!/bin/sh
dir=$(dirname "$0")
printf '%s\\n' "$*" >> "$dir/argv.log"
command=$1
shift
case $1 in --label=*) shift ;; esac
item="$dir/item-$(printf '%s' "$*" | tr ' /' '__')"
case $command in
  store) cat > "$item" ;;
  lookup) [ -f "$item" ] || exit 1; cat "$item" ;;
  clear) [ -f "$item" ] || exit 1; rm "$item" ;;
esac
`

const FAILING_SECRET_TOOL = `#!/bin/sh
echo "secret-tool: Could not connect: No such file or directory" >&2
exit 1
`

const credentials = { appId: "100000001", token: "SECRET-TOKEN" }

describe("createKeychainStore on Linux", () => {
  const platform = process.platform
  const path = process.env.PATH
  let bin: string

  const installSecretTool = async (script: string) => {
    await writeFile(join(bin, "secret-tool"), script)
    await chmod(join(bin, "secret-tool"), 0o755)
    process.env.PATH = [bin, path].join(delimiter)
  }

  const invocations = async () =>
    (await readFile(join(bin, "argv.log"), "utf8")).trim().split("\n")

  beforeEach(async () => {
    bin = await mkdtemp(join(tmpdir(), "qobuz-secret-tool-"))
    Object.defineProperty(process, "platform", { value: "linux" })
  })

  afterEach(async () => {
    Object.defineProperty(process, "platform", { value: platform })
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
    expect(await invocations()).toEqual([
      "store --label=qobuz-test (me) service qobuz-test account me",
      "lookup service qobuz-test account me",
      "clear service qobuz-test account me",
      "lookup service qobuz-test account me",
    ])
  })

  it("keeps the secret out of the command line", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)

    await createKeychainStore().save(credentials)

    const log = await invocations()
    expect(log).toEqual([
      "store --label=qobuz (credentials) service qobuz account credentials",
    ])
    expect(log.join("\n")).not.toContain(credentials.token)
  })

  it("loads undefined when nothing is stored", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)

    expect(await createKeychainStore().load()).toBeUndefined()
  })

  it("clears without error when nothing is stored", async () => {
    await installSecretTool(FAKE_SECRET_TOOL)

    await expect(createKeychainStore().clear()).resolves.toBeUndefined()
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
})
