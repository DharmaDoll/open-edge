for (const section of document.querySelectorAll("[data-filter]")) {
    const inputs = Array.from(section.querySelectorAll("input, select"));
    const rows = Array.from(section.querySelectorAll("tbody tr"));
    const filter = () => {
        const terms = inputs.map(input => input.value.trim().toLowerCase());
        let count = 0;
        for (const row of rows) {
            row.hidden = !terms.every((term, index) => {
                const cell = row.cells[index].textContent.toLowerCase();
                return !term || (inputs[index].tagName === "SELECT" ? cell === term : cell.includes(term));
            });
            if (!row.hidden) count++;
        }
        section.querySelector("output").textContent = count + " / " + rows.length;
        section.querySelector("p").hidden = count > 0 || rows.length === 0;
    };
    section.addEventListener("input", filter);
    section.addEventListener("change", filter);
    section.querySelector("button").addEventListener("click", () => {
        inputs.forEach(input => { input.value = ""; });
        filter();
    });
}
