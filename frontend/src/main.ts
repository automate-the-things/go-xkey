import { mount } from 'svelte';
import App from './App.svelte';
// The fonts of the window, in the weights that its text has, so that the
// window asks no server for a font.
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/inter/700.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/600.css';
import '@fontsource/jetbrains-mono/700.css';
import './app.css';

const target = document.getElementById('app');
if (target === null) {
  throw new Error('mount target #app not found');
}

export default mount(App, { target });
