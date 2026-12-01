// These containers are owned by the existing DOM helpers, so they have no Vue children.
export const vDomNodes = {
  mounted(element, { value }) {
    element.replaceChildren(...value);
  },
  updated(element, { value, oldValue }) {
    if (value !== oldValue) element.replaceChildren(...value);
  },
};
