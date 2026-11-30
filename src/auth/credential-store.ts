import { execFile } from "node:child_process"
import { finished } from "node:stream/promises"
import { promisify } from "node:util"

const exec = promisify(execFile)

export type StoredCredentials = {
  appId: string
  token: string
  savedAt?: string
}

export type CredentialStore = {
  load: () => Promise<StoredCredentials | undefined>
  save: (credentials: StoredCredentials) => Promise<void>
  clear: () => Promise<void>
}

export const createMemoryStore = (
  seed?: StoredCredentials,
): CredentialStore => {
  let current = seed
  return {
    load: async () => current,
    save: async (credentials) => {
      current = credentials
    },
    clear: async () => {
      current = undefined
    },
  }
}

export type KeychainStoreOptions = {
  service?: string
  account?: string
}

type KeychainBackend = {
  load: (service: string, account: string) => Promise<string | undefined>
  save: (service: string, account: string, value: string) => Promise<void>
  clear: (service: string, account: string) => Promise<void>
}

const macosKeychain: KeychainBackend = {
  load: async (service, account) => {
    try {
      const { stdout } = await exec("security", [
        "find-generic-password",
        "-s",
        service,
        "-a",
        account,
        "-w",
      ])
      return stdout
    } catch {
      return undefined
    }
  },
  save: async (service, account, value) => {
    await exec("security", [
      "add-generic-password",
      "-U",
      "-s",
      service,
      "-a",
      account,
      "-w",
      value,
    ])
  },
  clear: async (service, account) => {
    try {
      await exec("security", [
        "delete-generic-password",
        "-s",
        service,
        "-a",
        account,
      ])
    } catch {
      // nothing stored — nothing to clear
    }
  },
}

type ExecFailure = { code?: number | string; stderr?: string }

const secretServiceError = (error: unknown) => {
  const failure = error as ExecFailure
  const reason =
    failure.code === "ENOENT"
      ? "secret-tool not found"
      : failure.stderr?.trim() || String(error).trim()
  return new Error(
    `Could not reach the Secret Service (${reason}). Install libsecret (secret-tool) and make sure a Secret Service such as GNOME Keyring or KWallet is running.`,
    { cause: error },
  )
}

const runSecretTool = async (args: string[], input = "") => {
  const pending = exec("secret-tool", args)
  const stdin = pending.child.stdin!
  const written = finished(stdin)
  stdin.end(input)
  const [ran, wrote] = await Promise.allSettled([pending, written])
  if (ran.status === "rejected") throw ran.reason
  if (wrote.status === "rejected") throw wrote.reason
  return ran.value.stdout
}

const secretTool = (args: string[], input?: string) =>
  runSecretTool(args, input).catch((error: unknown) => {
    throw secretServiceError(error)
  })

const attributes = (service: string, account: string) => [
  "--",
  "service",
  service,
  "account",
  account,
]

// secret-tool exits 1 without a message both when no item matches and when
// the matching item stays locked, so a match found by search means locked.
const unlessLocked = async (
  error: unknown,
  service: string,
  account: string,
) => {
  const failure = error as ExecFailure
  if (failure.code !== 1 || failure.stderr !== "") {
    throw secretServiceError(error)
  }
  if (await secretTool(["search", ...attributes(service, account)])) {
    throw new Error(
      `The Secret Service entry for service "${service}", account "${account}" is locked. Unlock your keyring and try again.`,
    )
  }
  return undefined
}

const secretService: KeychainBackend = {
  load: (service, account) =>
    runSecretTool(["lookup", ...attributes(service, account)]).catch(
      (error: unknown) => unlessLocked(error, service, account),
    ),
  save: async (service, account, value) => {
    await secretTool(
      [
        "store",
        `--label=${service} (${account})`,
        ...attributes(service, account),
      ],
      value,
    )
  },
  clear: async (service, account) => {
    await runSecretTool(["clear", ...attributes(service, account)]).catch(
      (error: unknown) => unlessLocked(error, service, account),
    )
  },
}

const keychainBackends: Partial<Record<NodeJS.Platform, KeychainBackend>> = {
  linux: secretService,
  freebsd: secretService,
  openbsd: secretService,
  netbsd: secretService,
}

export const createKeychainStore = (
  options: KeychainStoreOptions = {},
): CredentialStore => {
  const service = options.service ?? "qobuz"
  const account = options.account ?? "credentials"
  const backend = keychainBackends[process.platform] ?? macosKeychain

  return {
    load: async () => {
      const value = await backend.load(service, account)
      if (value === undefined) return undefined
      try {
        return JSON.parse(value.trim()) as StoredCredentials
      } catch {
        return undefined
      }
    },
    save: async (credentials) => {
      const value = JSON.stringify({
        ...credentials,
        savedAt: credentials.savedAt ?? new Date().toISOString(),
      })
      await backend.save(service, account, value)
    },
    clear: () => backend.clear(service, account),
  }
}
