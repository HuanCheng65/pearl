<script lang="ts">
  /**
   * 右上角的面板：身份和偏好住在一起。
   *
   * 按文档（UI_DESIGN.md 四），设置和账户缩在右上角，不占场景位。现在真实
   * 存在的偏好只有三样——昵称、粒子、视差——所以它是一块小面板而不是一个
   * 场景。等偏好多到需要分区再升级，先造一个空荡荡的设置页才是浪费。
   */
  import { session } from '../lib/session.svelte'
  import { settings } from '../lib/settings.svelte'
</script>

<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape') settings.open = false
  }}
/>

{#if settings.open}
  <!-- 点面板外面就关。这层不上色：景深由背景层的 veil 负责，这里只接住点击。 -->
  <div class="scrim" onclick={() => (settings.open = false)} aria-hidden="true"></div>

  <div class="panel" role="dialog" aria-label="设置">
    <label class="field">
      <span class="label">昵称</span>
      <input
        class="selectable"
        bind:value={session.name}
        onblur={() => session.rememberName()}
        maxlength="24"
        spellcheck="false"
      />
    </label>

    <div class="group">
      <span class="label">效果</span>
      <label class="row">
        <span>环境粒子</span>
        <input type="checkbox" bind:checked={settings.particles} onchange={() => settings.save()} />
      </label>
      <label class="row">
        <span>指针视差</span>
        <input type="checkbox" bind:checked={settings.parallax} onchange={() => settings.save()} />
      </label>
    </div>
  </div>
{/if}

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 30;
  }

  .panel {
    position: fixed;
    top: calc(var(--top) - var(--s2));
    right: var(--pad-x);
    z-index: 31;
    width: 264px;
    padding: var(--s5);
    border-radius: var(--r3);
    background: var(--glass-2);
    backdrop-filter: blur(24px);
    box-shadow: var(--shadow-2);
    animation: rise 200ms cubic-bezier(0.22, 1, 0.36, 1);
  }

  @keyframes rise {
    from {
      opacity: 0;
      transform: translateY(-6px);
    }
  }

  .label {
    display: block;
    font-size: var(--t-cap);
    letter-spacing: 0.24em;
    text-transform: uppercase;
    color: var(--ink-3);
  }

  .field .label {
    margin-bottom: var(--s2);
  }

  .field input {
    width: 100%;
    padding: var(--s2) 0;
    border-bottom: 1px solid var(--line);
    color: var(--ink);
    transition: border-color var(--soft);
  }

  .field input:focus {
    border-color: var(--c3);
  }

  .group {
    margin-top: var(--s5);
  }

  .group .label {
    margin-bottom: var(--s2);
  }

  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: var(--s2) 0;
    font-size: var(--t-body);
    color: var(--ink-2);
    cursor: pointer;
  }

  /* 开关：一条轨道一颗球，不为它引控件库。 */
  .row input {
    appearance: none;
    width: 32px;
    height: 18px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.14);
    position: relative;
    cursor: pointer;
    transition: background var(--soft);
  }

  .row input::before {
    content: '';
    position: absolute;
    top: 2px;
    left: 2px;
    width: 14px;
    height: 14px;
    border-radius: 999px;
    background: var(--ink);
    transition: transform var(--pan);
  }

  .row input:checked {
    background: var(--c3);
  }

  .row input:checked::before {
    transform: translateX(14px);
  }
</style>
