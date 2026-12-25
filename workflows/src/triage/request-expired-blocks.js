// Asks the sub-workflow for the blocks that have expired.
return [{ json: { action: { type: 'list_expired', target: '' }, context: { stage: 'expiry' } } }];
