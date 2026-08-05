<script lang="ts">
  /**
   * 顶栏：一行纯文字，大字距。不做侧栏、不做图标栏（见 docs/UI_DESIGN.md 四）。
   *
   * 这一行同时就是窗口的标题栏。没有另一条不透明的横条压在画面上方——那是
   * 「启动器是画框」这条理念最先被破坏的地方，一道横切线把整幅背景切成两半。
   * 所以：窗口不要系统边框，这一行负责拖动、双击最大化，以及给窗口按钮让位。
   *
   * 场景带现在只有一个词。结构照五场景写好，多的那几个先不出现——文档里
   * 说场景数量有弹性，那这条弹性就该在代码里也是真的，而不是以后重写。
   */
  import { session } from '../lib/session.svelte'
  import { settings } from '../lib/settings.svelte'
  import { isTauri } from '../lib/platform'
  import SettingsPanel from './SettingsPanel.svelte'
  import WindowChrome from './WindowChrome.svelte'

  const SCENES = [{ key: 'play', word: '联机' }]

  let current = $state(0)

  /**
   * 双击标题栏最大化，自己接而不是靠拖动区代劳。
   *
   * Tauri 的拖动区自带这个行为，但它走的是另一条内部命令，要另外开一条权限。
   * 用我们已经有的那条做同一件事，能力清单就少一项。
   */
  async function toggleMaximize() {
    if (!isTauri) return
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    await getCurrentWindow().toggleMaximize()
  }
</script>

<!--
  拖动区盖住整行；里面的按钮和输入框自己会把事件截住，不会连带拖窗口。

  macOS 上不给这一行加左缩进。原生红绿灯待在窗口左上角它自己的位置，我们这
  一行在它下面十几个像素处——这样顶栏和下面的正文仍然对齐同一条左边线。把灯
  拉进这一行看着更「集成」，代价是顶栏要右移六七十像素，和正文错开，那是更
  贵的一笔。
-->
<header class="top">
  <!--
    拖动面自己一层，垫在这一行的内容底下。让它单独存在有两个好处：拖窗口
    不是一个控件，对屏幕阅读器就该是不存在的；而上面的按钮和文字天然盖在
    它前面，点它们不会连带拖动窗口。
  -->
  <div
    class="drag"
    data-tauri-drag-region
    ondblclick={toggleMaximize}
    aria-hidden="true"
  ></div>
  <div class="mark" aria-hidden="true"></div>
  <nav class="words">
    {#each SCENES as scene, i (scene.key)}
      <button aria-current={i === current} onclick={() => (current = i)}>{scene.word}</button>
    {/each}
  </nav>

  <!-- 右上角是身份和偏好的位置（见 UI_DESIGN.md 四）：名字就是入口，点开
       是昵称和效果开关。信令状态那条提示在场景底部，和场景内容待在一起。 -->
  <div class="right">
    {#if session.backendKind === 'demo'}
      <span class="demo">演示数据</span>
    {/if}
    <button class="me" onclick={() => (settings.open = !settings.open)}>{session.name}</button>
  </div>

  <WindowChrome />
</header>

<SettingsPanel />

<style>
  /*
   * 这一行同时是窗口的标题栏。挡不着别人：场景的内容从 --top 之后才开始，
   * 这上面本来是空的。
   */
  .top {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 20;
    display: flex;
    align-items: center;
    gap: var(--s6);
    padding: var(--s5) var(--pad-x);
    height: var(--top);
    /* 拖动的是窗口，不是这行里的文字。 */
    user-select: none;
    -webkit-user-select: none;
  }

  .drag {
    position: absolute;
    inset: 0;
  }

  .mark {
    width: 19px;
    height: 19px;
    border-radius: 6px;
    background: var(--c4);
    flex: none;
    box-shadow: 0 0 0 4px rgba(255, 255, 255, 0.06);
    transition: background 0.7s ease;
  }

  .words {
    display: flex;
    gap: var(--s6);
    font-size: var(--t-lead);
    letter-spacing: 0.22em;
    line-height: 24px;
  }

  .words button {
    padding: 2px 0;
    color: var(--ink-3);
    position: relative;
    transition: color 0.22s ease;
    letter-spacing: inherit;
  }

  .words button[aria-current='true'] {
    color: var(--ink);
  }

  .right {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: var(--s4);
    font-size: var(--t-cap);
    letter-spacing: 0.08em;
    /* 和窗口按钮同理：不提升就会被绝对定位的拖动面盖住。 */
    position: relative;
  }

  .demo {
    color: var(--ink-3);
    text-transform: uppercase;
    letter-spacing: 0.18em;
  }

  .me {
    padding: var(--s1) var(--s2);
    border-radius: var(--r1);
    color: var(--ink-2);
    font-size: var(--t-body);
    letter-spacing: normal;
    transition:
      color var(--soft),
      background var(--soft);
  }

  .me:hover {
    color: var(--ink);
    background: rgba(255, 255, 255, 0.07);
  }
</style>
