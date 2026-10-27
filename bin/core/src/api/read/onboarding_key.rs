use cicada_client::api::read::{
  GetOnboardingKey, ListOnboardingKeys,
};
use cicada_client::entities::capability::Capability;
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, redact_unreached},
  db::{
    query,
    sql::{Page, Sort},
  },
  permission::Access,
};

impl Resolve<ReadArgs> for ListOnboardingKeys {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The keys within the groups the caller's `onboarding_key:list`
    // reaches (every onboarding key capability implies it), their
    // public key where `onboarding_key:read` does.
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyList)?;
    let mut keys = query::onboarding_key::list_all_onboarding_keys(
      &self.terms,
      &self.groups,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      access.ids(Capability::OnboardingKeyList),
    )
    .await?;
    redact_unreached(&access, &mut keys);
    Ok(keys)
  }
}

//

impl Resolve<ReadArgs> for GetOnboardingKey {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyList)?;
    let mut key =
      query::onboarding_key::get_onboarding_key(&self.id.0).await?;
    access
      .ensure_reaches(Capability::OnboardingKeyList, &key.groups)?;
    redact_unreached(&access, std::slice::from_mut(&mut key));
    Ok(key)
  }
}
