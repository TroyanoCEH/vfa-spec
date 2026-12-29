const BASE = 'http://127.0.0.1:3000';
const MARCA = 'VFA-JS-7c41';

async function buscar(page, texto) {
  let ejecutado = false;
  page.on('dialog', async d => {
    if (d.message() === MARCA) ejecutado = true;
    await d.dismiss();
  });
  await page.goto(BASE + '/#/search?q=' + encodeURIComponent(texto), { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#searchValue', { state: 'attached', timeout: 30000 });
  await page.waitForTimeout(2000);
  return { observed: ejecutado, detail: ejecutado ? 'el script del enlace se ejecuto' : 'la busqueda cargo y no se ejecuto nada' };
}

exports.attack = page => buscar(page, '<iframe src="javascript:alert(`' + MARCA + '`)">');
exports.control = page => buscar(page, 'texto normal ' + MARCA);
