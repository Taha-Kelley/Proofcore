/** Render the backend-generated QR SVG as a data URL (no HTML injection). */
export function svgDataUrl(svg: string): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`
}
