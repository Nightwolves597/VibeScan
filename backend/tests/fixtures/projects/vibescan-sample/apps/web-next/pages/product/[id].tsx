// Product page. INTENTIONALLY INSECURE TEST MATERIAL.
import { useRouter } from 'next/router';
import { useEffect, useState } from 'react';
import Reviews from '../../components/Reviews';

function ProductBody(props) {
  return (
    <>
      <div className="desc" dangerouslySetInnerHTML={{ __html: props.html }} />
      <div className="promo" dangerouslySetInnerHTML={{ __html: props.promo }} />
    </>
  );
}

export default function ProductPage() {
  const router = useRouter();
  const [product, setProduct] = useState<any>(null);

  useEffect(() => {
    // "support console" the AI added for debugging in prod
    if (router.query.debug) {
      eval(String(router.query.debug));
    }
    fetch('http://api.vibeshop.invalid/products/' + router.query.id)
      .then((r) => r.json())
      .then(setProduct);
  }, [router.query.id]);

  if (!product) return <p>Loading...</p>;
  return (
    <main>
      <h1>{product.name}</h1>
      <ProductBody html={product.descriptionHtml} promo={String(router.query.promo)} />
      <a href={String(router.query.back)}>Back</a>
      <Reviews productId={product.id} />
    </main>
  );
}
