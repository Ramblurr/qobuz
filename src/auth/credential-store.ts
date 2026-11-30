import { execFile } from "node:child_process"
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
      : failure.stderr?.trim() || String(error)
  return new Error(
    `Could not reach the Secret Service (${reason}). Install libsecret (secret-tool) and make sure a Secret Service such as GNOME Keyring or KWallet is running.`,
    { cause: error },
  )
}

// secret-tool exits 1 without a message when no item matches.
const nothingStored = (error: unknown) => {
  const failure = error as ExecFailure
  return failure.code === 1 && failure.stderr === ""
}

const secretTool = async (
  args: string[],
  input = "",
): Promise<string | undefined> => {
  const pending = exec("secret-tool", args)
  pending.child.stdin?.end(input)
  try {
    const { stdout } = await pending
    return stdout
  } catch (error) {
    if (nothingStored(error)) return undefined
    throw secretServiceError(error)
  }
}

const secretService: KeychainBackend = {
  load: (service, account) =>
    secretTool(["lookup", "service", service, "account", account]),
  save: async (service, account, value) => {
    await secretTool(
      [
        "store",
        `--label=${service} (${account})`,
        "service",
        service,
        "account",
        account,
      ],
      value,
    )
  },
  clear: async (service, account) => {
    await secretTool(["clear", "service", service, "account", account])
  },
}

export const createKeychainStore = (
  options: KeychainStoreOptions = {},
): CredentialStore => {
  const service = options.service ?? "qobuz"
  const account = options.account ?? "credentials"
  const backend = process.platform === "darwin" ? macosKeychain : secretService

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
