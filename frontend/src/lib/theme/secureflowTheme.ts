/**
 * SecureFlow AI theme for Astryx.
 *
 * One graphite ramp with a faint green-grey cast, shared with styles.css so the
 * Astryx primitives and the application components never look like two products.
 * Chrome is monochrome; the accent is bone on dark and ink on light. Chroma is
 * reserved for severity, the live stream and chart series.
 */
import { defineTheme } from '@astryxdesign/core/theme';
import { neutralTheme } from '@astryxdesign/theme-neutral/built';

export const secureflowTheme = defineTheme({
  name: 'secureflow',
  extends: neutralTheme,
  typography: {
    scale: { base: 13, ratio: 1.2 },
    body: { family: 'Segoe UI', fallbacks: 'system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif' },
    heading: { family: 'Segoe UI', fallbacks: 'system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif' },
    code: { family: 'SFMono-Regular', fallbacks: 'ui-monospace, Menlo, Consolas, monospace' },
  },
  radius: { base: 6, multiplier: 1 },
  tokens: {
    '--color-accent': ['#1A1D19', '#E6E8E1'],
    '--color-on-accent': ['#F3F2ED', '#14170F'],

    '--color-background-body': ['#F3F2ED', '#0F1210'],
    '--color-background-surface': ['#FAF9F5', '#141715'],
    '--color-background-card': ['#FFFFFF', '#191D1A'],
    '--color-background-muted': ['#F0EFE8', '#121513'],
    '--color-background-popover': ['#FFFFFF', '#1F2420'],
    '--color-background-inverted': ['#141714', '#F0F1EB'],

    '--color-text-primary': ['#141714', '#E6E8E1'],
    '--color-text-secondary': ['#565C56', '#A2A8A0'],
    '--color-text-disabled': ['#8A908A', '#6C736C'],

    '--color-border': ['#E2E0D7', '#2A302B'],
    '--color-border-emphasized': ['#CFCDC2', '#3A423C'],

    '--color-error': ['#A8382E', '#E17C6E'],
    '--color-error-muted': ['#F6E4E1', '#241815'],
    '--color-on-error': ['#FFFFFF', '#14170F'],
    '--color-on-error-muted': ['#8F2F26', '#EAA79D'],

    '--color-warning': ['#8F5A12', '#D2903F'],
    '--color-warning-muted': ['#F7EBDE', '#241D14'],
    '--color-on-warning': ['#FFFFFF', '#14170F'],
    '--color-on-warning-muted': ['#7C4E10', '#E0B075'],

    '--color-success': ['#2F6B4F', '#6FA98A'],
    '--color-success-muted': ['#E3EDE6', '#16211A'],
    '--color-on-success': ['#FFFFFF', '#101510'],
    '--color-on-success-muted': ['#2F6B4F', '#8FC0A5'],

    '--color-info': ['#3D6480', '#8FB0C7'],
    '--color-info-muted': ['#E4EBF0', '#191F23'],
    '--color-on-info': ['#FFFFFF', '#101510'],
    '--color-on-info-muted': ['#325369', '#A8C4D6'],

    '--color-text-red': ['#A8382E', '#E17C6E'],
    '--color-background-red': ['#F6E4E1', '#241815'],
    '--color-border-red': ['#E3BDB7', '#47302A'],

    '--color-text-orange': ['#8F5A12', '#D2903F'],
    '--color-background-orange': ['#F7EBDE', '#241D14'],
    '--color-border-orange': ['#E2C6A6', '#473722'],

    '--color-text-yellow': ['#75610F', '#C9B268'],
    '--color-background-yellow': ['#F4EFD9', '#232013'],
    '--color-border-yellow': ['#DCCF9E', '#433D26'],

    '--color-text-green': ['#2F6B4F', '#8FC0A5'],
    '--color-background-green': ['#E3EDE6', '#16211A'],
    '--color-border-green': ['#BCD2C3', '#2B3B31'],

    '--color-text-blue': ['#3D6480', '#8FB0C7'],
    '--color-background-blue': ['#E4EBF0', '#191F23'],
    '--color-border-blue': ['#C2D0D9', '#2E3C44'],

    '--color-text-teal': ['#2F6B4F', '#8FC0A5'],
    '--color-background-teal': ['#E3EDE6', '#16211A'],
    '--color-border-teal': ['#BCD2C3', '#2B3B31'],

    '--color-text-purple': ['#565C56', '#9AA19A'],
    '--color-background-purple': ['#EDECE6', '#1E211E'],
    '--color-border-purple': ['#D6D4CA', '#343934'],

    '--color-text-cyan': ['#3D6480', '#8FB0C7'],
    '--color-background-cyan': ['#E4EBF0', '#191F23'],
    '--color-border-cyan': ['#C2D0D9', '#2E3C44'],

    '--color-text-pink': ['#565C56', '#9AA19A'],
    '--color-background-pink': ['#EDECE6', '#1E211E'],
    '--color-border-pink': ['#D6D4CA', '#343934'],

    '--color-text-gray': ['#565C56', '#9AA19A'],
    '--color-background-gray': ['#EDECE6', '#1E211E'],
    '--color-border-gray': ['#D6D4CA', '#343934'],

    '--color-overlay': ['rgba(20, 23, 20, 0.32)', 'rgba(6, 8, 6, 0.66)'],
    '--color-track': ['#E7E5DC', '#242924'],
    '--color-skeleton': ['#ECEAE2', '#1B1F1C'],

    '--focus-outline-color': ['#1A1D19', '#E6E8E1'],
    '--focus-outline-width': '2px',
    '--focus-outline-offset': '2px',
  },
  components: {
    card: {
      base: { boxShadow: 'none', borderColor: 'var(--color-border)' },
      'variant:default': { backgroundColor: 'var(--color-background-card)' },
    },
    table: { base: { fontSize: '12.5px' } },
    banner: { base: { fontSize: '12.5px' } },
  },
});

export default secureflowTheme;
