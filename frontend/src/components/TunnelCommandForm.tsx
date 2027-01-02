import { useId, useState, type JSX } from "react";
import { Check, Copy } from "lucide-react";
import { Input } from "@/components/ui/input";
import { useCopy } from "@/hooks/useCopy";
import { readCurrentOrigin } from "@/lib/origin";
import {
  buildTunnelCommandParts,
  type TunnelCommandOS,
} from "@/lib/tunnelCommand";
import { cn } from "@/lib/utils";
import {
  classifyShareInput,
  type ShareKind,
} from "../../../shared/tunnel/share-input";

const TARGET_KIND_LABEL: Record<ShareKind, string> = {
  url: "URL",
  file: "File",
  port: "Port",
};
const TARGET_PLACEHOLDER = "Port, URL, or file path";
const SECTION_LABEL_CLASS = "text-sm font-medium text-foreground dark:text-zinc-100";
const INLINE_FIELD_CLASS =
  "flex items-center overflow-hidden rounded-md border border-border/80 bg-secondary/55 focus-within:border-ring focus-within:ring-1 focus-within:ring-ring/30 dark:border-white/10 dark:bg-secondary/60";
const INLINE_INPUT_CLASS =
  "h-9 border-0 bg-transparent px-3 text-sm font-semibold text-foreground placeholder:text-muted-foreground shadow-none focus-visible:ring-0 dark:text-zinc-100 dark:placeholder:text-zinc-500";

function buildOSButtonClass(selected: boolean): string {
  return cn(
    "flex-1 rounded-sm px-3 py-2 text-sm font-semibold transition-colors",
    selected
      ? "bg-card text-foreground shadow-sm ring-1 ring-border/80 dark:bg-background dark:text-zinc-100 dark:ring-transparent"
      : "text-muted-foreground hover:text-foreground dark:text-zinc-500 dark:hover:text-zinc-300"
  );
}

export function TunnelCommandForm(): JSX.Element {
  const inputId = useId();
  const [os, setOS] = useState<TunnelCommandOS>("unix");
  const [target, setTarget] = useState("");
  const [name, setName] = useState("");
  const { copiedKey, copy } = useCopy();

  const currentOrigin = readCurrentOrigin();
  const share = classifyShareInput(target);
  const { installBlock, runBlock, command } = buildTunnelCommandParts({
    currentOrigin,
    share,
    name,
    os,
  });
  const copied = copiedKey === command;

  return (
    <div className="space-y-4 py-1">
      <div className="space-y-2">
        <label className={SECTION_LABEL_CLASS}>Platform</label>
        <div className="flex rounded-md bg-border p-1 dark:bg-secondary/60">
          <button
            type="button"
            onClick={() => setOS("unix")}
            className={buildOSButtonClass(os === "unix")}
          >
            Linux / macOS
          </button>
          <button
            type="button"
            onClick={() => setOS("windows")}
            className={buildOSButtonClass(os === "windows")}
          >
            Windows
          </button>
        </div>
      </div>

      <div className="space-y-2">
        <div className="flex items-center gap-2">
          <label htmlFor={`${inputId}-host`} className={SECTION_LABEL_CLASS}>
            Target
          </label>
          {target.trim() !== "" && (
            <span
              className="rounded bg-muted px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-normal text-muted-foreground"
              title="Detected target type"
            >
              {TARGET_KIND_LABEL[share.kind]}
            </span>
          )}
        </div>
        <div className={INLINE_FIELD_CLASS}>
          <Input
            id={`${inputId}-host`}
            type="text"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            placeholder={TARGET_PLACEHOLDER}
            aria-label="Local port, URL, or file path to expose"
            className={INLINE_INPUT_CLASS}
          />
        </div>
        <div className="flex flex-wrap gap-1.5" aria-label="Accepted targets">
          {[
            ["Port", "3000"],
            ["URL", "http://localhost:3000"],
            ["File", "index.html"],
          ].map(([kind, example]) => (
            <button
              key={kind}
              type="button"
              onClick={() => setTarget(example)}
              className="rounded-full border border-border/70 px-2 py-0.5 text-[11px] text-muted-foreground transition-colors hover:border-border hover:text-foreground"
            >
              {kind}
              <span className="mx-1 opacity-60">·</span>
              {example}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-2">
        <label htmlFor={`${inputId}-name`} className={SECTION_LABEL_CLASS}>
          Name{" "}
          <span className="ml-1 text-xs font-normal text-muted-foreground">
            optional
          </span>
        </label>
        <div className={INLINE_FIELD_CLASS}>
          <Input
            id={`${inputId}-name`}
            type="text"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="my-app"
            className={INLINE_INPUT_CLASS}
          />
        </div>
      </div>

      <div className="space-y-2">
        <label className={SECTION_LABEL_CLASS}>Generated Command</label>
        <div className="relative rounded-md bg-secondary/55 shadow-sm ring-1 ring-border/70 dark:bg-secondary/60 dark:ring-transparent">
          <pre className="overflow-x-auto whitespace-pre-wrap break-all p-3 pr-12 font-mono text-sm leading-7 text-foreground dark:text-zinc-100">
            <span className="block">{installBlock}</span>
            <span className="mt-2 block">{runBlock}</span>
          </pre>
          <button
            type="button"
            onClick={() => void copy(command, command)}
            className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md p-2 transition-colors hover:bg-background/70 dark:hover:bg-black/20"
            aria-label="Copy command"
          >
            {copied ? (
              <Check className="h-4 w-4 text-emerald-400" />
            ) : (
              <Copy className="h-4 w-4 text-muted-foreground dark:text-zinc-500" />
            )}
          </button>
        </div>
        <p className="text-xs leading-5 text-muted-foreground dark:text-zinc-500">
          This command makes your app public without Portal sign-in. Relay discovery
          is on, so other relays may also serve your app. Run{" "}
          <code>portal expose --help</code> for access controls and relay options.
        </p>
      </div>
    </div>
  );
}
