"use client";

import * as React from "react";

import { useMutation } from "@tanstack/react-query";
import { DownloadIcon, SearchIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { OsintAccount, OsintReport } from "@/lib/types";

function parseUsernames(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim().replace(/^@/, ""))
    .filter(Boolean);
}

function confidenceVariant(confidence: OsintAccount["confidence"]): "default" | "secondary" | "outline" {
  switch (confidence) {
    case "likely":
      return "default";
    case "possible":
      return "secondary";
    default:
      return "outline";
  }
}

function confidenceLabel(confidence: OsintAccount["confidence"]): string {
  switch (confidence) {
    case "likely":
      return t("Likely");
    case "possible":
      return t("Possible");
    default:
      return t("Weak");
  }
}

export default function OsintPage() {
  const [name, setName] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [usernames, setUsernames] = React.useState("");
  const [location, setLocation] = React.useState("");
  const [company, setCompany] = React.useState("");

  const check = useMutation({
    mutationFn: () =>
      api.osintCheck({
        name: name.trim(),
        email: email.trim(),
        usernames: parseUsernames(usernames),
        location: location.trim(),
        company: company.trim(),
      }),
    onError: (e) => toast.error(t("Check failed: {error}", { error: e.message })),
  });
  const report: OsintReport | undefined = check.data;

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    check.mutate();
  };

  const download = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `people-osint-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("People OSINT")}</h1>
        <p className="text-muted-foreground text-sm">
          {t(
            "Find public accounts and profile data that may belong to a person, so you can warn them about their exposure.",
          )}
        </p>
      </div>

      <Card className="border-amber-500/50">
        <CardContent className="flex items-start gap-3 py-4">
          <ShieldAlertIcon className="mt-0.5 size-5 shrink-0 text-amber-600 dark:text-amber-400" />
          <p className="text-sm">
            {t(
              "Only public data is queried. Matches are leads, not proof of identity; confirm with the person before acting. Do not use this to harass or dox anyone.",
            )}
          </p>
        </CardContent>
      </Card>

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-base">{t("Who should be checked?")}</CardTitle>
        </CardHeader>
        <CardContent>
          <form className="grid gap-4" onSubmit={submit}>
            <div className="grid gap-2">
              <Label htmlFor="osint-name">{t("Full name")}</Label>
              <Input
                id="osint-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Alice Example"
                autoComplete="off"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="osint-email">{t("Email")}</Label>
              <Input
                id="osint-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alice@example.com"
                autoComplete="off"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="osint-usernames">{t("Usernames")}</Label>
              <Input
                id="osint-usernames"
                value={usernames}
                onChange={(e) => setUsernames(e.target.value)}
                placeholder="alice, alice.example"
                autoComplete="off"
              />
              <p className="text-muted-foreground text-xs">{t("Comma or space separated, without @.")}</p>
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor="osint-location">{t("Location (optional)")}</Label>
                <Input
                  id="osint-location"
                  value={location}
                  onChange={(e) => setLocation(e.target.value)}
                  placeholder="Berlin"
                  autoComplete="off"
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="osint-company">{t("Company (optional)")}</Label>
                <Input
                  id="osint-company"
                  value={company}
                  onChange={(e) => setCompany(e.target.value)}
                  placeholder="Example Inc"
                  autoComplete="off"
                />
              </div>
            </div>
            <div>
              <Button type="submit" disabled={check.isPending}>
                <SearchIcon />
                {check.isPending ? t("Checking…") : t("Run check")}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {report && (
        <div className="grid gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-muted-foreground text-sm">
              {t("Checked {time}", { time: new Date(report.checked_at).toLocaleString() })}
            </p>
            <Button variant="outline" size="sm" onClick={download}>
              <DownloadIcon />
              {t("Download report")}
            </Button>
          </div>

          {report.warnings.length > 0 && (
            <Card className="gap-2">
              <CardContent className="grid gap-1 py-4 text-sm">
                {report.warnings.map((w) => (
                  <p key={w}>{w}</p>
                ))}
              </CardContent>
            </Card>
          )}

          {report.accounts.length === 0 ? (
            <Card>
              <CardContent className="py-8 text-center text-muted-foreground text-sm">
                {t("No public accounts found.")}
              </CardContent>
            </Card>
          ) : (
            <div className="grid gap-3">
              {report.accounts.map((account) => (
                <Card key={`${account.source}|${account.username}|${account.url}`} className="gap-2">
                  <CardHeader>
                    <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                      <span className="capitalize">{account.source}</span>
                      {account.username && <span className="font-mono text-sm">@{account.username}</span>}
                      <Badge variant={confidenceVariant(account.confidence)}>
                        {confidenceLabel(account.confidence)}
                      </Badge>
                      <span className="text-muted-foreground text-xs">
                        {t("Score {score}", { score: String(account.score) })}
                      </span>
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="grid gap-2 text-sm">
                    {account.url && (
                      <p>
                        <a
                          className="text-primary underline underline-offset-4"
                          href={account.url}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {account.url}
                        </a>
                      </p>
                    )}
                    {account.display_name && <p>{account.display_name}</p>}
                    {account.bio && <p className="text-muted-foreground">{account.bio}</p>}
                    <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground text-xs">
                      {account.location && (
                        <span>
                          {t("Location")}: {account.location}
                        </span>
                      )}
                      {account.company && (
                        <span>
                          {t("Company")}: {account.company}
                        </span>
                      )}
                      {account.email && (
                        <span>
                          {t("Public email")}: {account.email}
                        </span>
                      )}
                    </div>
                    {account.evidence.length > 0 && (
                      <div>
                        <p className="font-medium text-xs">{t("Evidence")}</p>
                        <ul className="list-inside list-disc text-muted-foreground text-xs">
                          {account.evidence.map((e) => (
                            <li key={e}>{e}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}

          <Card className="gap-2">
            <CardHeader>
              <CardTitle className="text-base">{t("Sources")}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {report.sources.map((source) => (
                <div key={source.source} className="flex flex-wrap items-center gap-2">
                  <Badge variant={source.status === "error" ? "destructive" : "outline"}>
                    {source.source}: {source.status}
                    {source.status === "ok" ? ` (${source.found})` : ""}
                  </Badge>
                  {source.message && <span className="text-muted-foreground text-xs">{source.message}</span>}
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
