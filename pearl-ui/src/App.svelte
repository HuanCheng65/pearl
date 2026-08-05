<script lang="ts">
  /**
   * 画框。
   *
   * 背景层在最下面，场景带铺在上面，顶栏浮在最上。场景带现在只有一个场景，
   * 但横向平移的结构是留着的：以后加实例、补给、衣柜，是往 track 里塞，
   * 不是改这里的模型。
   */
  import Backdrop from './components/Backdrop.svelte'
  import TopBar from './components/TopBar.svelte'
  import Multiplayer from './components/Multiplayer.svelte'
  import { session } from './lib/session.svelte'
  import { settings } from './lib/settings.svelte'

  /**
   * 演示后端认一个 ?demo=host|join，直接跳进那个状态。
   *
   * 为了做界面：主机和访客的样子占了这个场景的绝大部分，每次手点两下才能
   * 看到一眼，改一行 CSS 的代价就变成了十秒。只有假后端认这个参数，真后端
   * 那边连读都不读，所以它进不了打包出去的行为里。
   */
  // 上次用的名字。读它是异步的，所以那个输入框会有一帧是默认值——比等一个
  // 空白窗口好，而且没有记住过名字时那一帧就是最终状态。
  void session.loadName()

  if (session.backendKind === 'demo') {
    const wanted = new URLSearchParams(location.search).get('demo')
    if (wanted === 'host') session.host('Steve')
    if (wanted === 'join') session.join('pearl://483920517304', 'Alex')
  }

  /**
   * 背景的种子。开了房就用房间码——一个房间一张脸，朋友截图发出来也是这张。
   * 没开房时用一个固定值，第一次打开的那一屏必须是设计好的，不是随机的。
   */
  const seed = $derived(session.code ?? 'pearl')
  /** 生长种子借用连上的人数：房间越热闹，构图越密。 */
  const hours = $derived(session.connected.length * 45)
</script>

<Backdrop
  {seed}
  {hours}
  particles={settings.particles}
  parallax={settings.parallax}
  away={settings.open}
/>
<TopBar />

<main class="track">
  <section class="stage">
    <Multiplayer />
  </section>
</main>

<style>
  .track {
    position: relative;
    z-index: 10;
    height: 100%;
    display: flex;
    transition: transform var(--pan);
  }

  .stage {
    flex: none;
    width: 100vw;
    height: 100%;
  }
</style>
