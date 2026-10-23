document.addEventListener("DOMContentLoaded", function () {
  const input = document.getElementById("search-input");
  if (!input) return;

  function filterCards() {
    const q = input.value.trim().toLowerCase();
    const cards = document.querySelectorAll(".grid .card");
    cards.forEach((card) => {
      const text = card.innerText.toLowerCase();
      if (!q || text.includes(q)) {
        card.style.display = "";
      } else {
        card.style.display = "none";
      }
    });
  }

  input.addEventListener("input", filterCards);
});

