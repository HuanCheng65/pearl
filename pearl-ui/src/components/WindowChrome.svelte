<script lang="ts">
  /**
   * 窗口按钮，Windows 和 Linux 上由我们画。
   *
   * 尺寸和顺序照平台来，不照我们的审美来：46×32 的点击区、最小化 / 最大化 /
   * 关闭从左到右、关闭悬停变红。这几件事是肌肉记忆，改一个玩家就会点错。
   * 属于我们的只有那层玻璃、图标的线宽和悬停的过渡——这些不影响谁在哪儿。
   *
   * 图标是手写的路径而不是图标库：三个 10×10 的形状，用库反而更重。
   */
  import { onMount } from 'svelte'
  import { drawsCaptionButtons } from '../lib/platform'

  let maximized = $state(false)

  async function windowApi() {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    return getCurrentWindow()
  }

  onMount(() => {
    if (!drawsCaptionButtons) return
    let unlisten: (() => void) | undefined
    void (async () => {
      const win = await windowApi()
      maximized = await win.isMaximized()
      // 最大化不只由我们的按钮触发——双击标题栏、Win+↑、拖到屏幕顶端都会，
      // 图标必须跟着窗口的真实状态走。
      unlisten = await win.onResized(async () => {
        maximized = await win.isMaximized()
      })
    })()
    return () => unlisten?.()
  })

  const minimize = async () => (await windowApi()).minimize()
  const toggle = async () => (await windowApi()).toggleMaximize()
  const close = async () => (await windowApi()).close()
</script>

{#if drawsCaptionButtons}
  <div class="chrome">
    <button class="cap" onclick={minimize} aria-label="最小化">
      <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0 5h10" /></svg>
    </button>
    <button class="cap" onclick={toggle} aria-label={maximized ? '还原' : '最大化'}>
      {#if maximized}
        <svg viewBox="0 0 10 10" aria-hidden="true">
          <path d="M2.5 0.5h7v7h-7z" />
          <path d="M0.5 2.5h5v7h-5z" />
        </svg>
      {:else}
        <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0.5 0.5h9v9h-9z" /></svg>
      {/if}
    </button>
    <button class="cap close" onclick={close} aria-label="关闭">
      <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0 0l10 10M10 0L0 10" /></svg>
    </button>
  </div>
{/if}

<style>
  .chrome {
    display: flex;
    align-self: stretch;
    /* 顶到窗口的边。按钮和窗口角之间留白会让「关闭」变得难点，而它是最需要
       随手点到的一个。 */
    margin: calc(var(--s5) * -1) calc(var(--pad-x) * -1) auto 0;
    /* 顶栏的拖动面是绝对定位的，而定位元素画在普通流的兄弟之上——不提升这一排，
       点击就全落在拖动面上，关闭按钮变成拖窗口。 */
    position: relative;
  }

  .cap {
    width: 46px;
    height: 32px;
    display: grid;
    place-items: center;
    color: var(--ink-2);
    transition:
      background var(--pan),
      color var(--pan);
  }

  .cap svg {
    width: 10px;
    height: 10px;
    /* 1px 而不是更粗：这三个形状要读起来像系统画的，不像图标。 */
    stroke: currentColor;
    stroke-width: 1;
    fill: none;
    shape-rendering: crispEdges;
  }

  .cap:hover {
    background: rgba(255, 255, 255, 0.09);
    color: var(--ink);
  }

  .cap:active {
    background: rgba(255, 255, 255, 0.05);
  }

  /* 关闭是唯一一个用色的：这是平台的约定，不是我们的强调色能替代的位置。 */
  .cap.close:hover {
    background: #c42b1c;
    color: #fff;
  }

  .cap.close:active {
    background: #b3271a;
  }
</style>
