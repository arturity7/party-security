const q = new URLSearchParams(location.search).get('q') ?? '';

async function search(text) {
  document.querySelector('#title').innerHTML = `Results for ${text}`;
  const drinks = await (await fetch(`/drinks/search?q=${encodeURIComponent(text)}`)).json();
  const list = document.querySelector('#list');
  list.replaceChildren(...drinks.map((drink) => {
    const item = document.createElement('li');
    item.textContent = `${drink.name}: ${drink.price}`;
    return item;
  }));
}

document.querySelector('#q').addEventListener('change', (event) => search(event.target.value));
if (q) search(q);
