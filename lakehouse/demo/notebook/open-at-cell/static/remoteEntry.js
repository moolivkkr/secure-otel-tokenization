// JupyterLab add-on for the demo: a link such as .../endpoint.ipynb#cell-id=q04 opens the notebook at that cell.
// JupyterLab itself looks at the part after # before the notebook is open, and then forgets it.
(window._JUPYTERLAB = window._JUPYTERLAB || {})["open-at-cell"] = {
  init: () => {},
  get: () => Promise.resolve(() => ({
    __esModule: true,
    default: {
      id: "open-at-cell:plugin",
      autoStart: true,
      activate: (app) => {
        const target = window.location.hash;
        if (!/^#cell-id=q\d\d$/.test(target)) return;
        const go = (tries) => {
          const w = app.shell.currentWidget;
          if (w && w.context && w.setFragment) w.context.ready.then(() => setTimeout(() => w.setFragment(target), 300));
          else if (tries) setTimeout(() => go(tries - 1), 200);
        };
        app.restored.then(() => go(50));
      },
    },
  })),
};
