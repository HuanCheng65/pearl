<script lang="ts">
  /**
   * 顶栏：一行纯文字，大字距。不做侧栏、不做图标栏（见 docs/UI_DESIGN.md 四）。
   *
   * 场景带现在只有一个词。结构照五场景写好，多的那几个先不出现——文档里
   * 说场景数量有弹性，那这条弹性就该在代码里也是真的，而不是以后重写。
   */
  import { session } from '../lib/session.svelte'

  const SCENES = [{ key: 'play', word: '联机' }]

  let current = $state(0)
</script>

<header class="top">
  <div class="mark" aria-hidden="true"></div>
  <nav class="words">
    {#each SCENES as scene, i (scene.key)}
      <button aria-current={i === current} onclick={() => (current = i)}>{scene.word}</button>
    {/each}
  </nav>

  <div class="right">
    {#if !session.signalOnline}
      <!-- 信令断了不等于连接断了：已经连上的人还在，只是没人能再加入。
           这条区别值得说清楚，否则玩家会以为一切都完了。 -->
      <span class="warn">房间暂时联系不上 · 已连上的人不受影响</span>
    {/if}
    {#if session.backendKind === 'demo'}
      <span class="demo">演示数据</span>
    {/if}
  </div>
</header>

<style>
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
    pointer-events: none;
  }

  .top > * {
    pointer-events: auto;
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
  }

  .warn {
    color: var(--ink-2);
    padding: var(--s1) var(--s3);
    border: 1px solid var(--line);
    border-radius: 999px;
    background: var(--glass);
  }

  .demo {
    color: var(--ink-3);
    text-transform: uppercase;
    letter-spacing: 0.18em;
  }
</style>
