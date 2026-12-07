<!-- The wordmark: a sealed jar with a light in it. Full riff on wide screens, `umpio.` on
     narrow. `name` is the instance: `umpio-dev` for a source build. -->
<script lang="ts">
  import { NAME } from "$lib/identity";

  let { name = NAME }: { name?: string } = $props();
</script>

<span class="halo-wordmark umpio-wordmark">
  <svg
    class="glyph"
    viewBox="0 0 64 64"
    fill="none"
    stroke="currentColor"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path d="M21 9h22M21 14h22" stroke-width="3" />
    <path
      d="M23 14v4c-5.5 2.5-9 6.5-9 12.5V48a7 7 0 0 0 7 7h22a7 7 0 0 0 7-7V30.5c0-6-3.5-10-9-12.5v-4"
      stroke-width="3"
    />
    <path d="M20 45V30.5c0-2.3.8-4.7 4.9-6.7" stroke-width="2.5" stroke-opacity=".45" />
    <circle cx="32" cy="38" r="7" fill="#f78f08" stroke="none" />
  </svg><span class="riff">what happens in umpio stays in&nbsp;</span>{name}<span class="accent"
    >.</span
  >
</span>

<style>
  .umpio-wordmark {
    font-size: 15px;
    user-select: none;
  }

  @media (max-width: 900px) {
    .riff {
      display: none;
    }
  }
</style>
