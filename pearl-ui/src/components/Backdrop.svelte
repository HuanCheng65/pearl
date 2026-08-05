<script lang="ts">
  /**
   * 背景层，四层结构（见 docs/UI_DESIGN.md 六）。自下而上：
   *
   *   背景层  两张生成式画布，一张常驻一张做呼吸相位
   *   特效层  粒子、视差
   *   遮罩层  可读性暗角
   *   内容层  不在这里，由 App 铺在上面
   *
   * 支点规则也在这里落地：画完一张就把色板写进 :root 的 --c0..--c4，
   * 界面其余部分全部向它取色。
   */
  import { onMount } from 'svelte'
  import { paint, tokens, grainDataUrl, type BiomeOptions } from '../lib/biome'

  interface Props {
    /** 恒定种子。房间码是最自然的选择：一个房间一张脸。 */
    seed: string
    /** 生长种子，这里用连接上的人数——房间越热闹，构图越密。 */
    hours?: number
    /** 特效开关，跟着设置走。 */
    particles?: boolean
    parallax?: boolean
    /** 焦点不在舞台上时（面板展开等），背景下沉。 */
    away?: boolean
  }

  let { seed, hours = 0, particles = true, parallax = true, away = false }: Props = $props()

  let base = $state<HTMLCanvasElement>()
  let phase = $state<HTMLCanvasElement>()
  let particleCanvas = $state<HTMLCanvasElement>()
  let grain = $state('')
  let move = $state<HTMLElement>()
  let paused = $state(false)

  const options = (): BiomeOptions => ({ name: seed, hours })

  function render() {
    if (!base || !phase) return
    // 半分辨率再放大：这本来就是大色块，没有细节可损失，而每个像素都要跑
    // 几次 fbm。全分辨率画一张的代价是几百毫秒，在窗口缩放时会卡住。
    const w = Math.round(window.innerWidth * 0.55)
    const h = Math.round(window.innerHeight * 0.55)
    if (base.width !== w || base.height !== h) {
      base.width = phase.width = w
      base.height = phase.height = h
    }
    const { r, stops } = paint(base, options(), 0, 0.5)
    // 呼吸：同一张画的另一个相位，用极慢的淡入淡出叠上去。以分钟为尺度，
    // 几乎不可察觉，但界面没有死住。
    paint(phase, options(), 0.85, 0.42)
    const palette = tokens(stops, r.env, r.tMax)
    palette.forEach((c, i) => document.documentElement.style.setProperty(`--c${i}`, c))
    // 支点规则的另一半：色板不光要交出颜色，还要交出压在强调色上的文字色。
    // --c4 在深色群系或深夜会沉下去，写死深色字就会在那些时候糊掉。
    const [cr, cg, cb] = palette[4]!.match(/\d+/g)!.map(Number)
    const luminance = (0.2126 * cr! + 0.7152 * cg! + 0.0722 * cb!) / 255
    document.documentElement.style.setProperty(
      '--on-accent',
      luminance > 0.55 ? '#0a0f12' : '#f2f5f5',
    )
    document.documentElement.style.setProperty('--accent-glow', `rgba(${cr}, ${cg}, ${cb}, 0.3)`)
  }

  function startParticles() {
    if (!particleCanvas) return
    const cv = particleCanvas
    const ctx = cv.getContext('2d')!
    const resize = () => {
      cv.width = window.innerWidth
      cv.height = window.innerHeight
    }
    resize()
    window.addEventListener('resize', resize)

    const P = Array.from({ length: 34 }, () => ({
      x: Math.random(),
      y: Math.random(),
      r: 0.6 + Math.random() * 1.7,
      s: 0.00006 + Math.random() * 0.00018,
      o: 0.2 + Math.random() * 0.5,
    }))
    let raf = 0
    let last = 0
    const frame = (t: number) => {
      raf = requestAnimationFrame(frame)
      // 25fps 足够，粒子是环境不是内容。省下的帧留给别的。
      if (t - last < 40) return
      last = t
      ctx.clearRect(0, 0, cv.width, cv.height)
      if (!particles || paused) return
      ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--c4').trim()
      for (const q of P) {
        q.y -= q.s * 1000
        if (q.y < -0.02) {
          q.y = 1.02
          q.x = Math.random()
        }
        ctx.globalAlpha = q.o * 0.5
        ctx.beginPath()
        ctx.arc(q.x * cv.width, q.y * cv.height, q.r, 0, 6.283)
        ctx.fill()
      }
      ctx.globalAlpha = 1
    }
    raf = requestAnimationFrame(frame)
    return () => {
      cancelAnimationFrame(raf)
      window.removeEventListener('resize', resize)
    }
  }

  onMount(() => {
    grain = grainDataUrl()
    render()

    let resizeTimer: ReturnType<typeof setTimeout>
    const onResize = () => {
      clearTimeout(resizeTimer)
      resizeTimer = setTimeout(render, 160)
    }
    window.addEventListener('resize', onResize)

    // 视差：背景反向漂移几像素，产生纵深。前景漂得更少，这里只管背景。
    const onPointer = (e: PointerEvent) => {
      if (!parallax || !move || paused) return
      const dx = (e.clientX / window.innerWidth - 0.5) * -14
      const dy = (e.clientY / window.innerHeight - 0.5) * -10
      move.style.transform = `translate3d(${dx}px, ${dy}px, 0)`
    }
    window.addEventListener('pointermove', onPointer)

    // 性能红线：窗口失焦立刻暂停。
    const onVisibility = () => {
      paused = document.hidden || !document.hasFocus()
      document.body.classList.toggle('paused', paused)
    }
    document.addEventListener('visibilitychange', onVisibility)
    window.addEventListener('blur', onVisibility)
    window.addEventListener('focus', onVisibility)

    const stopParticles = startParticles()
    return () => {
      window.removeEventListener('resize', onResize)
      window.removeEventListener('pointermove', onPointer)
      document.removeEventListener('visibilitychange', onVisibility)
      window.removeEventListener('blur', onVisibility)
      window.removeEventListener('focus', onVisibility)
      stopParticles?.()
    }
  })

  // 种子变了就是另一个房间，重画。
  $effect(() => {
    void seed
    void hours
    render()
  })
</script>

<div id="bg" class:away>
  <div id="bgMove" bind:this={move}>
    <div id="bgDrift">
      <canvas bind:this={base}></canvas>
      <canvas id="bgPhase" bind:this={phase}></canvas>
    </div>
  </div>
  <div id="grain" style:background-image={grain ? `url(${grain})` : 'none'}></div>
  <div id="scrim"></div>
  <canvas id="particles" bind:this={particleCanvas} class:hidden={!particles}></canvas>
  <div id="veil"></div>
</div>

<style>
  #bg {
    position: fixed;
    inset: 0;
    z-index: 0;
    overflow: hidden;
    background: var(--c0);
  }

  #bgMove {
    position: absolute;
    inset: -6%;
    transition:
      transform 560ms cubic-bezier(0.22, 1, 0.36, 1),
      filter var(--soft),
      opacity var(--soft);
    will-change: transform;
  }

  #bgMove canvas {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    object-fit: cover;
  }

  /* 呼吸：168 秒一轮，慢到看不见它在动，只觉得画面是活的。 */
  #bgPhase {
    animation: breathe 168s ease-in-out infinite;
    opacity: 0;
  }

  @keyframes breathe {
    0%,
    100% {
      opacity: 0;
    }
    50% {
      opacity: 0.55;
    }
  }

  #bgDrift {
    position: absolute;
    inset: 0;
    animation: drift 150s ease-in-out infinite;
    will-change: transform;
  }

  @keyframes drift {
    0%,
    100% {
      transform: translate3d(-7px, 3px, 0) scale(1);
    }
    50% {
      transform: translate3d(7px, -4px, 0) scale(1.025);
    }
  }

  #grain {
    position: absolute;
    inset: 0;
    opacity: 0.05;
    mix-blend-mode: overlay;
    background-size: 110px 110px;
    pointer-events: none;
  }

  /*
   * 遮罩层。文档里写的是「检测文字区域背后亮度，超标就淡入局部遮罩」，
   * 那需要采样画布，成本和复杂度都不低。这里先用固定的三道渐变兜底：
   * 顶栏和底部信息条的位置是定的，生成式色板的明度也是我们自己控的，
   * 所以最坏情况可以算得出来。真正的自适应遮罩等背景源支持图片和视频
   * 壁纸时再做——那时候才会有算不出来的亮度。
   */
  #scrim {
    position: absolute;
    inset: 0;
    pointer-events: none;
    background:
      linear-gradient(180deg, rgba(0, 0, 0, 0.42) 0%, transparent 26%),
      linear-gradient(0deg, rgba(0, 0, 0, 0.55) 0%, transparent 46%),
      radial-gradient(130% 95% at 50% 42%, transparent 55%, rgba(0, 0, 0, 0.34) 100%);
  }

  #particles {
    position: absolute;
    inset: 0;
    pointer-events: none;
    opacity: 0.55;
  }

  #particles.hidden {
    display: none;
  }

  /* 景深：焦点浮上来时背景模糊下沉。 */
  #veil {
    position: absolute;
    inset: 0;
    background: rgba(6, 9, 11, 0.62);
    opacity: 0;
    transition: opacity var(--pan);
    pointer-events: none;
  }

  #bg.away #veil {
    opacity: 1;
  }

  #bg.away #bgMove {
    filter: blur(22px) saturate(0.88);
  }
</style>
