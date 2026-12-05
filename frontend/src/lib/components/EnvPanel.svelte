<script lang="ts">
  import { api } from "$lib/api";
  import ConnectSection from "$lib/components/ConnectSection.svelte";
  import CopyCommand from "$lib/components/CopyCommand.svelte";
  import CredentialsSection from "$lib/components/CredentialsSection.svelte";
  import DiskSection from "$lib/components/DiskSection.svelte";
  import InstallsSection from "$lib/components/InstallsSection.svelte";
  import PortsSection from "$lib/components/PortsSection.svelte";
  import ProjectSection from "$lib/components/ProjectSection.svelte";
  import RulesSection from "$lib/components/RulesSection.svelte";
  import SelftestSection from "$lib/components/SelftestSection.svelte";
  import SharesSection from "$lib/components/SharesSection.svelte";
  import VariablesSection from "$lib/components/VariablesSection.svelte";
  import WorkspaceSection from "$lib/components/WorkspaceSection.svelte";
  import { act, app, stopEnv } from "$lib/stores/app.svelte";

  const d = $derived(app.detail);
</script>

{#if d}
  <!-- Sections hold per-env state (pull plan, self-test report): a new env starts them fresh. -->
  {#key app.env}
    <div class="panel">
      <p class="label">env</p>
      <h2>{d.name}</h2>
      <p class="muted small">
        dev {d.dev}, gate {d.gate}{d.gate_status ? `, ${d.gate_status.rules} rules` : ""}
      </p>
      {#if d.error}<p class="warn">{d.error}</p>{/if}
      {#if app.overview?.runtime}
        <p class="muted small">runtime: {app.overview.runtime}</p>
      {/if}
      <p class="muted small">isolation: {d.isolation}</p>
      {#if !d.sudo || d.sudo_needs_recreate}
        <p class="muted small">
          sudo: {d.sudo ? "on" : "off, no root for its user"}{d.sudo_needs_recreate
            ? ", once its container is made anew:"
            : ""}
        </p>
        {#if d.sudo_needs_recreate}
          <CopyCommand cmd={`luoto up -e ${d.name} --recreate`} />
        {/if}
      {/if}
      <div class="actions">
        {#if d.dev === "running"}
          <button class="btn" disabled={!!app.busy} onclick={() => void stopEnv(d.name)}
            >Stop</button
          >
        {:else}
          <button
            class="btn primary"
            disabled={!!app.busy}
            onclick={() => void act("starting…", () => api.action(d.name, "up"), `${d.name} is up`)}
            >Start</button
          >
        {/if}
        <SelftestSection />
      </div>

      {#each d.warnings as w, n (n)}<p class="warn">{w}</p>{/each}

      <WorkspaceSection />
      <SharesSection />
      <DiskSection />
      <ProjectSection />
      <InstallsSection />
      <PortsSection />
      <ConnectSection />
      <CredentialsSection />
      <VariablesSection />
      <RulesSection />
    </div>
  {/key}
{:else}
  <p class="muted">select an env</p>
{/if}

<style>
  h2 {
    margin: 0;
    font-size: 15px;
  }
</style>
