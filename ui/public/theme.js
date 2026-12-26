// Before the first paint: the chosen theme, and the colour of the browser's bar with it.
(function () {
  var apply = function () {
    var theme = localStorage.getItem('theme')
    if (theme) document.documentElement.setAttribute('data-theme', theme)
    else document.documentElement.removeAttribute('data-theme')
    var metas = document.querySelectorAll('meta[name="theme-color"]')
    for (var i = 0; i < metas.length; i++) {
      var dark = metas[i].getAttribute('media').indexOf('dark') > 0
      metas[i].setAttribute('content', theme ? (theme === 'dark' ? '#15181b' : '#fff') : dark ? '#15181b' : '#fff')
    }
  }
  apply()
  addEventListener('theme', apply)
  addEventListener('DOMContentLoaded', apply)
})()
