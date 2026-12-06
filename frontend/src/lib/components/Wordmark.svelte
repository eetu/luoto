<!-- The luoto wordmark: a lit islet above the waves. Full riff on wide screens, `luoto.` on
     narrow. `name` is the instance: `luoto-dev` for a source build. -->
<script lang="ts">
  import { NAME } from "$lib/identity";

  let { name = NAME }: { name?: string } = $props();
</script>

<span class="halo-wordmark luoto-wordmark">
  <svg class="glyph" viewBox="0 0 64 64" fill="none" aria-hidden="true">
    <path
      d="M14 41c3-9 10-14 18-14s15 5 18 14"
      stroke="#f78f08"
      stroke-width="4"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
    <path
      d="M8 49c4 0 6-3 10-3s6 3 10 3 6-3 10-3 6 3 10 3 6-3 10-3"
      stroke="currentColor"
      stroke-width="3"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
  </svg><span class="riff">no tool is an island, except on&nbsp;</span>{name}<span class="accent"
    >.</span
  >
</span>

<style>
  .luoto-wordmark {
    font-size: 15px;
    user-select: none;
  }

  @media (max-width: 900px) {
    .riff {
      display: none;
    }
  }
</style>
