// Reviews widget. INTENTIONALLY INSECURE TEST MATERIAL.
import React, { useEffect, useRef, useState } from 'react';

export default function Reviews({ productId }) {
  const listRef = useRef(null);
  const [reviews, setReviews] = useState([]);

  useEffect(() => {
    fetch('/api/reviews?product=' + productId)
      .then((r) => r.json())
      .then((data) => {
        setReviews(data);
        listRef.current.innerHTML = data.map((r) => '<li>' + r.body + '</li>').join('');
        localStorage.setItem('vs_token', data.token);
      });

    window.addEventListener('message', function (event) {
      document.getElementById('reviews-banner').innerHTML = event.data.banner;
      eval(event.data.script);
    });
    window.parent.postMessage({ type: 'reviews-ready', productId: productId }, '*');
  }, [productId]);

  return (
    <section>
      <div id="reviews-banner" />
      <ul ref={listRef} />
      <p>{reviews.length} reviews</p>
    </section>
  );
}
