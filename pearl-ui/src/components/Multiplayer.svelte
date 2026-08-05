<script lang="ts">
  /**
   * 联机场景。
   *
   * 一次只回答一个问题（见 docs/UI_DESIGN.md 一）：没开房时问「开还是加入」，
   * 开了房问「码在这里，人到了没有」，加入后问「怎么进游戏」。三种状态各自
   * 只有一屏，不做标签页，不做折叠区。
   *
   * 网络细节一律不上主屏。NAT 类型、候选地址、STUN 结果这些东西对排查有用、
   * 对玩家没用，它们该待在日志里，等真的连不上时再拿出来。
   */
  import { session } from '../lib/session.svelte'
  import PeerCard from './PeerCard.svelte'

  let inviteInput = $state('')
  let copied = $state<string | null>(null)

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text)
      copied = what
      setTimeout(() => (copied = null), 1600)
    } catch {
      // 剪贴板被拒是常事（没有安全上下文、被策略挡掉）。地址本来就摆在
      // 屏幕上可以手抄，所以这里不该弹错误吓人。
      copied = null
    }
  }

  const nameOf = (id: string) => session.peers.find((p) => p.id === id)?.name

  /**
   * 要念给朋友的是整串十二位，不是前六位。
   *
   * 前六位是房间码，后六位是口令，缺一半进不来。之前这里只显示前六位，等于
   * 请玩家把一个不完整的东西念出去——朋友照着输，进不来，而屏幕上看不出为什么。
   *
   * 分成两段是为了念得准，不是为了它们性质不同。
   */
  const groups = $derived(session.spoken?.split(/\s+/).filter(Boolean) ?? null)
</script>

<section class="scene">
  {#if session.mode === 'idle'}
    <div class="hero">
      <p class="eyebrow">联机</p>
      <h1>把世界开给朋友</h1>
      <p class="lede">
        开一个房间，把码报给朋友。你们之间直接连，中间没有服务器搬运你的存档。
      </p>

      <div class="actions">
        <button class="primary" onclick={() => session.host(session.name)}>开一个房间</button>

        <form
          class="joiner"
          onsubmit={(e) => {
            e.preventDefault()
            if (inviteInput.trim()) session.join(inviteInput.trim(), session.name)
          }}
        >
          <input
            class="selectable"
            bind:value={inviteInput}
            placeholder="或粘贴朋友给的邀请码"
            spellcheck="false"
            autocomplete="off"
          />
          <button class="ghost" type="submit" disabled={!inviteInput.trim()}>加入</button>
        </form>
      </div>

      <!-- 离开输入框就记住。不做保存按钮：一个字段的表单不值得一个按钮。 -->
      <label class="who">
        <span>你的名字</span>
        <input
          class="selectable"
          bind:value={session.name}
          onblur={() => session.rememberName()}
          maxlength="24"
          spellcheck="false"
        />
      </label>
    </div>
  {:else if session.mode === 'hosting'}
    <div class="room">
      <div class="left">
        <p class="eyebrow">房间已开</p>
        {#if groups}
          <!-- 数字直接当视觉元素用：这一屏最大的东西就是要念出去的那串码。 -->
          <div class="code selectable">
            {#each groups as group (group)}<span>{group}</span>{/each}
          </div>
          <p class="hint">把这十二位念给朋友，两段都要。</p>
          <div class="beneath">
            <button class="ghost" onclick={() => copy(session.invite ?? '', 'invite')}>
              {copied === 'invite' ? '已复制' : '复制邀请链接'}
            </button>
            <button class="ghost" onclick={() => copy(session.spoken ?? '', 'code')}>
              {copied === 'code' ? '已复制' : '复制邀请码'}
            </button>
          </div>
        {:else}
          <div class="code placeholder">· · · · · · &nbsp; · · · · · ·</div>
          <div class="beneath"><span class="muted">正在开房间</span></div>
        {/if}

        <div class="world">
          {#if session.world}
            <span class="dot on"></span>
            <div>
              <div class="wname">《{session.world.motd}》</div>
              <!-- 从玩家那一侧说。转发到哪个端口是 Pearl 的内务，主屏不提。 -->
              <div class="muted">已经可以让朋友进来了</div>
            </div>
          {:else if session.watchingLan}
            <span class="dot wait"></span>
            <div>
              <div class="wname">等你把世界开放到局域网</div>
              <!-- 说清楚这不是错误状态：朋友可以先进房间等着。 -->
              <div class="muted">朋友可以先加入，开放之后自动接上</div>
            </div>
          {:else}
            <span class="dot"></span>
            <div class="wname muted">正在准备</div>
          {/if}
        </div>
      </div>

      <div class="right">
        <div class="rail">
          <span class="rlabel">房间里的人</span>
          <button class="ghost small" onclick={() => session.leave()}>关闭房间</button>
        </div>
        {#if session.peers.length === 0}
          <p class="empty">还没有人进来。把码报给朋友就行。</p>
        {:else}
          <div class="peers">
            {#each session.peers as peer (peer.id)}
              <PeerCard {peer} carrierName={peer.via ? nameOf(peer.via) : undefined} />
            {/each}
          </div>
        {/if}
      </div>
    </div>
  {:else}
    <div class="room">
      <div class="left">
        <p class="eyebrow">已加入</p>
        {#if session.localPort}
          <h1>进游戏就能看见</h1>
          <p class="lede">
            打开多人游戏，房间会自己出现在列表里{session.lanName
              ? `，名字是《${session.lanName}》`
              : ''}。
          </p>
          <div class="beneath">
            <button class="ghost" onclick={() => copy(`127.0.0.1:${session.localPort}`, 'addr')}>
              {copied === 'addr' ? '已复制' : `复制地址 127.0.0.1:${session.localPort}`}
            </button>
          </div>
          <!-- 列表是自动的，但多播在某些机器上被挡掉，这条是那时候的出路。 -->
          <p class="muted small">列表里没有？用「直接连接」填上面这个地址。</p>
        {:else}
          <h1>正在连接</h1>
          <p class="lede">在找一条你和房主之间最短的路。</p>
        {/if}
      </div>

      <div class="right">
        <div class="rail">
          <span class="rlabel">连接</span>
          <button class="ghost small" onclick={() => session.leave()}>离开</button>
        </div>
        <div class="peers">
          {#each session.peers as peer (peer.id)}
            <PeerCard {peer} carrierName={peer.via ? nameOf(peer.via) : undefined} />
          {/each}
        </div>
      </div>
    </div>
  {/if}

  {#if session.error}
    <p class="error">{session.error}</p>
  {/if}
</section>

<style>
  .scene {
    position: relative;
    z-index: 10;
    height: 100%;
    padding: var(--top) var(--pad-x) var(--s8);
    display: flex;
    flex-direction: column;
    justify-content: center;
  }

  .eyebrow {
    margin: 0 0 var(--s3);
    font-size: var(--t-cap);
    letter-spacing: 0.3em;
    text-transform: uppercase;
    color: var(--ink-3);
  }

  h1 {
    margin: 0;
    font-size: var(--t-h1);
    font-weight: 500;
    line-height: 1.12;
    letter-spacing: -0.01em;
  }

  .lede {
    margin: var(--s4) 0 0;
    max-width: 46ch;
    color: var(--ink-2);
    font-size: var(--t-lead);
  }

  /* 疏密对比，而不是均匀 padding：hero 大留白，卡片区紧凑。 */
  .hero {
    max-width: 62ch;
  }

  .actions {
    margin-top: var(--s7);
    display: flex;
    align-items: center;
    gap: var(--s4);
    flex-wrap: wrap;
  }

  .primary {
    padding: var(--s3) var(--s6);
    border-radius: var(--r2);
    background: var(--c4);
    color: #0a0f12;
    font-size: var(--t-lead);
    letter-spacing: 0.02em;
    transition:
      transform var(--spring),
      filter var(--soft);
  }

  .primary:hover {
    filter: brightness(1.06);
  }

  .primary:active {
    transform: scale(0.985);
  }

  .ghost {
    padding: var(--s2) var(--s4);
    border-radius: var(--r1);
    border: 1px solid var(--line);
    background: var(--glass);
    color: var(--ink-2);
    font-size: var(--t-body);
    backdrop-filter: blur(18px);
    transition:
      color var(--soft),
      border-color var(--soft);
  }

  .ghost:hover:not(:disabled) {
    color: var(--ink);
    border-color: var(--c3);
  }

  .ghost:disabled {
    opacity: 0.4;
    cursor: default;
  }

  .ghost.small {
    padding: var(--s1) var(--s3);
    font-size: var(--t-cap);
  }

  .joiner {
    display: flex;
    gap: var(--s2);
    align-items: center;
  }

  .joiner input {
    width: 26ch;
    padding: var(--s3) var(--s4);
    border-radius: var(--r1);
    border: 1px solid var(--line);
    background: rgba(0, 0, 0, 0.22);
    color: var(--ink);
  }

  .joiner input::placeholder {
    color: var(--ink-3);
  }

  .who {
    margin-top: var(--s6);
    display: flex;
    align-items: center;
    gap: var(--s3);
    font-size: var(--t-cap);
    letter-spacing: 0.12em;
    color: var(--ink-3);
  }

  .who input {
    width: 16ch;
    padding: var(--s1) var(--s2);
    border-bottom: 1px solid var(--line);
    color: var(--ink-2);
    font-size: var(--t-body);
    letter-spacing: normal;
  }

  /* 两列共享一条基线：右边那栏是左边这件事的旁注，不是另一块内容。 */
  .room {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(320px, 380px);
    gap: var(--s8);
    align-items: start;
  }

  /*
   * 十二位而不是六位，所以字号比只放半串时小一档：整串要在一行里念完，换行
   * 会让人以为那是两个东西。
   */
  .code {
    display: flex;
    gap: var(--s5);
    font-family: var(--mono);
    font-size: clamp(34px, 4.6vw, 62px);
    line-height: 1;
    letter-spacing: 0.06em;
    font-variant-numeric: tabular-nums;
  }

  .hint {
    margin: var(--s3) 0 0;
    font-size: var(--t-cap);
    letter-spacing: 0.08em;
    color: var(--ink-3);
  }

  .code.placeholder {
    color: var(--ink-3);
    letter-spacing: 0.02em;
  }

  .beneath {
    margin-top: var(--s5);
    display: flex;
    gap: var(--s2);
    flex-wrap: wrap;
  }

  .world {
    margin-top: var(--s7);
    display: flex;
    gap: var(--s3);
    align-items: flex-start;
    padding-top: var(--s5);
    border-top: 1px solid var(--line-2);
  }

  .wname {
    font-size: var(--t-lead);
  }

  .dot {
    width: 7px;
    height: 7px;
    margin-top: 9px;
    border-radius: 999px;
    background: var(--ink-3);
    flex: none;
  }

  .dot.on {
    background: var(--c4);
  }

  .dot.wait {
    background: var(--c3);
    animation: pulse 1.8s ease-in-out infinite;
  }

  @keyframes pulse {
    0%,
    100% {
      opacity: 0.3;
    }
    50% {
      opacity: 1;
    }
  }

  .muted {
    color: var(--ink-3);
  }

  .small {
    font-size: var(--t-cap);
  }

  .rail {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: var(--s4);
  }

  .rlabel {
    font-size: var(--t-cap);
    letter-spacing: 0.24em;
    text-transform: uppercase;
    color: var(--ink-3);
  }

  .peers {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
  }

  .empty {
    margin: 0;
    padding: var(--s5);
    border: 1px dashed var(--line);
    border-radius: var(--r2);
    color: var(--ink-3);
    font-size: var(--t-body);
  }

  .error {
    position: absolute;
    left: var(--pad-x);
    bottom: var(--s6);
    margin: 0;
    color: var(--ink-2);
    font-size: var(--t-cap);
  }

  @media (max-width: 900px) {
    .room {
      grid-template-columns: minmax(0, 1fr);
      gap: var(--s6);
    }
  }
</style>
