<!-- An address the page doesn't have: the jar, empty. -->
<script lang="ts">
  import { resolve } from "$app/paths";
  import { page } from "$app/state";
</script>

<main class="nothing">
  <svg
    class="jar"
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
  </svg>
  <h1>
    {page.status === 404 ? "nothing in this jar." : (page.error?.message ?? "something broke.")}
  </h1>
  <a href={resolve("/")}>back to your envs</a>
</main>

<style>
  .nothing {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 10px;
    align-items: center;
    justify-content: center;
    padding: 24px;
  }

  .jar {
    width: 96px;
    height: 96px;
    margin-bottom: 8px;
  }

  h1 {
    margin: 0;
    font-size: 18px;
    font-weight: 600;
  }

  a {
    color: var(--halo-text-muted);
    text-decoration-color: var(--halo-accent);
    text-underline-offset: 0.2em;
  }

  a:hover {
    color: var(--halo-accent);
  }
</style>
