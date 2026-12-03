// Système de mouvement : révélations au défilement, compteurs, inclinaison des cartes, progression de lecture,
// transition entre pages. Uniquement transform/opacity ; tout est désactivé ou immédiat en mouvement réduit.
import React, { useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router-dom'

export const reducedMotion = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
const coarsePointer = () => typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches

/** Observe les éléments `.reveal` du conteneur et ajoute `in` une seule fois quand ils entrent dans la fenêtre. */
export function useReveal<T extends HTMLElement>(deps: any[] = []) {
  const ref = useRef<T>(null)
  useEffect(() => {
    const root = ref.current
    if (!root) return
    const items = root.querySelectorAll<HTMLElement>('.reveal:not(.in)')
    if (!items.length) return
    if (reducedMotion() || !('IntersectionObserver' in window)) {
      items.forEach((el) => el.classList.add('in'))
      return
    }
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target) }
    }, { threshold: 0.15, rootMargin: '0px 0px -8% 0px' })
    items.forEach((el) => io.observe(el))
    return () => io.disconnect()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return ref
}

/** Compteur animé : interpole de 0 vers la valeur en ~700 ms (courbe de sortie), immédiat en mouvement réduit. */
export function useCountUp(value: number | null | undefined, duration = 700) {
  const [n, setN] = useState<number>(value ?? 0)
  const prev = useRef(0)
  useEffect(() => {
    if (value == null || Number.isNaN(value)) return
    const from = prev.current, to = value
    prev.current = to
    if (reducedMotion() || from === to) { setN(to); return }
    let raf = 0
    const t0 = performance.now()
    const tick = (t: number) => {
      const p = Math.min(1, (t - t0) / duration)
      const e = 1 - Math.pow(1 - p, 3)
      setN(Math.round((from + (to - from) * e) * 10) / 10)
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [value, duration])
  return value == null ? null : n
}

/** Nombre animé pour les tuiles de statistiques. `suffix` pour « % », « j »… */
export function Num({ value, suffix = '', empty = '—' }: { value: number | null | undefined; suffix?: string; empty?: React.ReactNode }) {
  const n = useCountUp(typeof value === 'number' ? value : null)
  if (value == null) return <>{empty}</>
  return <>{Number.isInteger(value) ? Math.round(n ?? 0) : n}{suffix}</>
}

/** Inclinaison 3D légère suivant le pointeur (≤ 6°). Inactive au toucher et en mouvement réduit. */
export function useTilt(max = 6) {
  const enabled = !coarsePointer() && !reducedMotion()
  const onMove = (e: React.PointerEvent<HTMLElement>) => {
    if (!enabled) return
    const el = e.currentTarget
    const r = el.getBoundingClientRect()
    const x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5
    el.style.setProperty('--rx', `${(-y * max).toFixed(2)}deg`)
    el.style.setProperty('--ry', `${(x * max).toFixed(2)}deg`)
    el.style.setProperty('--mx', `${((x + 0.5) * 100).toFixed(1)}%`)
    el.style.setProperty('--my', `${((y + 0.5) * 100).toFixed(1)}%`)
  }
  const onLeave = (e: React.PointerEvent<HTMLElement>) => {
    const el = e.currentTarget
    el.style.removeProperty('--rx')
    el.style.removeProperty('--ry')
  }
  return enabled ? { onPointerMove: onMove, onPointerLeave: onLeave, className: 'tilt' } : { className: '' }
}

/** Barre de progression de lecture (3 px en haut de la page d'accueil). */
export function ScrollProgress() {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    let raf = 0
    const update = () => {
      raf = 0
      const doc = document.documentElement
      const max = doc.scrollHeight - doc.clientHeight
      el.style.transform = `scaleX(${max > 0 ? Math.min(1, doc.scrollTop / max) : 0})`
    }
    const onScroll = () => { if (!raf) raf = requestAnimationFrame(update) }
    update()
    window.addEventListener('scroll', onScroll, { passive: true })
    window.addEventListener('resize', onScroll)
    return () => { window.removeEventListener('scroll', onScroll); window.removeEventListener('resize', onScroll); if (raf) cancelAnimationFrame(raf) }
  }, [])
  return <div ref={ref} className="readbar" aria-hidden="true" />
}

/** Transition entre pages de l'espace : fondu + translation du contenu à chaque changement de route. */
export function PageTransition({ children }: { children: React.ReactNode }) {
  const { pathname } = useLocation()
  return <div key={pathname} className="page-enter">{children}</div>
}

/** Indice de défilement horizontal : ajoute `scrolled-x` au conteneur quand il reste du contenu à droite. */
export function useScrollHint<T extends HTMLElement>() {
  const ref = useRef<T>(null)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const update = () => {
      const more = el.scrollWidth - el.clientWidth - el.scrollLeft > 4
      el.classList.toggle('more-right', more)
      el.classList.toggle('more-left', el.scrollLeft > 4)
    }
    update()
    el.addEventListener('scroll', update, { passive: true })
    const ro = 'ResizeObserver' in window ? new ResizeObserver(update) : null
    ro?.observe(el)
    return () => { el.removeEventListener('scroll', update); ro?.disconnect() }
  }, [])
  return ref
}
